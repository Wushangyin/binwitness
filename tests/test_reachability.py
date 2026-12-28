"""Reachability: the class-file reader's bytecode walk, the graph and its search, the annotation of findings, and a
scan that carries them, online and replayed offline."""
import hashlib
import re
import time
import types
from pathlib import Path

import pytest

from binwitness import classfile, fixes, output, progress, reachability
from binwitness.localdb import LocalDb
from binwitness.net import Net
from binwitness.reachability import Delivery, Entry, FixReader, Program, Unit, annotate, match_classes

from helpers import ScriptedTransport, make_class, make_constants_class, make_jar, make_zip

LOOSE = reachability.LOOSE


def unit(label, classes=(), resources=None):
    held = Unit(label)
    for data in classes:
        name = classfile.read(data).name
        held.take(f"{name}.class", data)
    for name, text in (resources or {}).items():
        held.take(name, text.encode())
    return held


def program(application, *libraries, **options):
    # As a scan has it: the application's classes are the files outside any jar.
    units = {LOOSE: application, **{f"lib{i}": lib for i, lib in enumerate(libraries)}}
    return Program(units, {LOOSE: None}, **options)


# ---- the class file ---------------------------------------------------------------------------------------------

def test_the_bytecode_walk_finds_what_a_method_creates_and_the_class_literals_it_takes():
    info = classfile.read(make_class("com/acme/App", interfaces=("com/acme/Api",), calls=(("org/lib/Util", "go"),),
                                     fields=(("org/lib/Conf", "LEVEL"),), new=("org/lib/Impl",),
                                     literals=("org/lib/Plugin", "[Lorg/lib/Array;", "java/lang/String"),
                                     strings=("org.lib.Named",), main=True))
    # The walk had to step over a tableswitch, a lookupswitch and two wide instructions to get there.
    assert info.made == ("org/lib/Impl",)
    assert info.literals == ("org/lib/Plugin",)
    assert info.refs == {"org/lib/Impl": ("<init>()",), "org/lib/Util": ("go()",), "org/lib/Conf": ("LEVEL",)}
    assert info.names == ("org.lib.Named",) and info.marks == ("main",)
    assert info.virtual == () and info.concrete


def test_only_what_the_code_uses_counts_not_what_the_constant_pool_holds():
    info = classfile.read(make_class("com/acme/App", unused=(("org/lib/Hidden", "run"),)))
    assert "org/lib/Hidden" not in info.refs and "org/lib/Hidden" not in info.made


def test_calls_through_dispatch_and_the_methods_a_class_declares_are_told_apart():
    info = classfile.read(make_class("com/acme/App", calls=(("org/lib/Util", "go"),),
                                     virtual=(("org/lib/Base", "handle"),),
                                     interface_calls=(("org/lib/Api", "decode"),), declares=("decode",)))
    assert info.virtual == (("org/lib/Api", "decode()V"), ("org/lib/Base", "handle()V"))
    assert info.refs["org/lib/Api"] == ("decode()",) and info.refs["org/lib/Base"] == ("handle()",)
    assert "decode()V" in info.declared and "<init>()V" not in info.declared and "run()V" not in info.declared
    assert not classfile.read(make_class("org/lib/Shape", abstract=True)).concrete


def test_classes_read_together_have_their_strings_once_and_say_the_same():
    one = make_class("com/acme/App", calls=(("org/lib/Util", "go"),), strings=("org.lib.Named",), declares=("run",))
    two = make_class("com/acme/Other", calls=(("org/lib/Util", "go"),), strings=("org.lib.Named",), declares=("run",))
    known = {}
    first, second = classfile.read(one, known), classfile.read(two, known)
    assert (first, second) == (classfile.read(one), classfile.read(two))
    [owner], [again] = first.refs, second.refs
    assert owner is again and first.refs[owner] is second.refs[again]
    assert first.names[0] is second.names[0]


def test_a_class_literal_past_index_255_is_read_from_ldc_w():
    # The unused references fill the constant pool before the literal is put in it, so that it is loaded by ldc_w.
    padding = tuple(("org/pad/Padding", f"m{i}") for i in range(100))
    data = make_class("com/acme/App", unused=padding, literals=("org/lib/Late",))
    assert re.search(rb"\x13[\x01-\xff].\x57", data, re.DOTALL)
    info = classfile.read(data)
    assert info.literals == ("org/lib/Late",)


@pytest.mark.parametrize("change, message", [
    ({"prefix": b"\xfe"}, "unknown instruction 0xfe"),
    ({"prefix": b"\xc4\x00"}, "wide of an instruction it cannot modify"),
    ({"literals": ("org.lib.Dotted",)}, "not a class name"),
    ({"new": ("[Lorg/lib/Array;",)}, "an array type where a class is required"),
    ({"prefix": b"\x01\xb9\x00\x01\x00\x00"}, "invokeinterface of wrong operands"),
    ({"prefix": b"\xba\x00\x01\x00\x01"}, "invokedynamic of wrong operands"),
    ({"annotations": ("Lorg/lib/Marker;",), "nesting": 5000}, "annotations nested too deep")])
def test_code_that_is_not_bytecode_is_refused(change, message):
    with pytest.raises(classfile.Malformed, match=message):
        classfile.read(make_class("com/acme/App", **change))


def test_an_interface_call_whose_count_is_not_the_slots_of_its_arguments_is_refused():
    data = make_class("com/acme/App", interface_calls=(("org/lib/Codec", "decode"),))
    *_, call = re.finditer(rb"\x01\xb9..\x01\x00", data, re.DOTALL)
    assert classfile.read(data).virtual == (("org/lib/Codec", "decode()V"),)
    with pytest.raises(classfile.Malformed, match="invokeinterface of wrong operands"):
        classfile.read(data[:call.start() + 4] + b"\x02" + data[call.start() + 5:])
    assert classfile.argument_slots("(JI[DLjava/lang/String;D)V") == 7
    assert classfile.argument_slots("()[[Ljava/lang/Object;") == 0
    for descriptor in ("()", "(I)QQ", "(Lfoo.bar;)V", "(L;)V", "(Ljava//String;)V", "(I)VV", "(" + "[" * 256 + "I)V",
                       "I)V", "(I"):
        with pytest.raises(classfile.Malformed, match="method descriptor"):
            classfile.argument_slots(descriptor)


def test_reading_bootstrap_methods_grows_with_their_number_not_its_square():
    def fastest(count):
        data = make_class("com/acme/App", lambdas=tuple(("org/lib/Impl", f"m{i}") for i in range(count)))
        timings = []
        for _ in range(5):
            started = time.perf_counter()
            classfile.read(data)
            timings.append(time.perf_counter() - started)
        return min(timings)
    # Eight times the methods: about eight times the time when each is walked once, some fifty when re-walked.
    assert fastest(4000) < 20 * fastest(500)


def test_a_switch_whose_operands_run_past_its_code_is_refused_though_its_attribute_goes_on():
    whole = make_class("com/acme/App")
    end = whole.index(b"\xb1\x00\x00\x00\x00")    # run's return, then its empty exception table and attributes
    with pytest.raises(classfile.Malformed):
        classfile.read(whole[:end] + b"\xaa" + whole[end + 1:])


# new, ldc, sipush, invokeinterface in the place of the last return: the code's and the attribute's lengths stay.
@pytest.mark.parametrize("last", [b"\xbb", b"\x12", b"\x11", b"\xb9"])
def test_an_instruction_whose_operands_run_past_its_code_is_refused_though_its_attribute_goes_on(last):
    whole = make_class("com/acme/App")
    end = whole.index(b"\xb1\x00\x00\x00\x00")    # run's return, then its empty exception table and attributes
    with pytest.raises(classfile.Malformed, match="an instruction runs past the end of its code"):
        classfile.read(whole[:end] + last + whole[end + 1:])


def test_a_class_file_cut_short_or_with_bytes_after_it_is_refused():
    whole = make_class("com/acme/App", new=("org/lib/Impl",))
    code = whole.index(b"\xbb")    # the "new", cut off in the middle of its operand
    with pytest.raises(classfile.Malformed):
        classfile.read(whole[:code + 2])
    with pytest.raises(classfile.Malformed, match="bytes after the end"):
        classfile.read(whole + b"\x00")


def test_a_class_that_cannot_be_read_is_said_so_and_left_out():
    held = Unit("lib.jar")
    held.take("org/lib/Bad.class", make_class("org/lib/Bad", literals=("org.lib.Dotted",)))
    held.take("org/lib/Good.class", make_class("org/lib/Good"))
    assert list(held.classes) == ["org/lib/Good"]
    assert held.unreadable["org/lib/Bad.class"].startswith("not a class name")
    assert not held.wants("org/lib/Huge.class", reachability.CLASS_MAX + 1)
    assert "larger than" in held.unreadable["org/lib/Huge.class"]


def test_finding_names_in_a_long_text_takes_time_in_proportion_to_it():
    blob = "a" * 400_000 + "." + "b" * 400_000 + " org.lib.Named"
    started = time.perf_counter()
    found = [t for t in reachability._dotted_names(blob) if reachability._class_like(t)]
    assert found == ["org.lib.Named"] and time.perf_counter() - started < 2


def test_collecting_the_application_s_files_still_opens_an_archive_whatever_its_name(tmp_path):
    from binwitness.archive import Walker
    hidden = make_zip({"lib-1.0.jar": make_jar("org.example", "lib", "1.0")})
    war = tmp_path / "shop.war"
    war.write_bytes(make_zip({"WEB-INF/classes/META-INF/services/org.Api": "org.lib.Impl\n",
                              "WEB-INF/classes/META-INF/services/org.Bundle": hidden}))
    jar = ("jar", "shop.war!/WEB-INF/classes/META-INF/services/org.Bundle!/lib-1.0.jar")
    collected = [(i.kind, i.location) for i in Walker(code=True).walk(war)]
    assert jar in collected and ("resource", "shop.war!/WEB-INF/classes/META-INF/services/org.Api") in collected
    assert [(i.kind, i.location) for i in Walker().walk(war)] == [jar]


def test_a_class_named_only_in_a_comment_is_not_configured():
    held = unit("app", [], {
        "app.war!/WEB-INF/web.xml": "<web-app><!-- <servlet><servlet-class>org.lib.Old</servlet-class></servlet> -->"
                                    "<servlet><servlet-class>org.lib.New</servlet-class></servlet></web-app>",
        "lib.jar!/META-INF/services/org.lib.Api": "# org.lib.Retired\norg.lib.Current # the one in use\n",
        "app.war!/WEB-INF/classes/app.properties": "! handler=org.lib.Skipped\nhandler=org.lib.Kept\n"})
    assert list(held.declared) == ["org.lib.New"]
    assert held.resources["META-INF/services/org.lib.Api"] == ("org.lib.Current",)
    assert held.resources["app.properties"] == ("org.lib.Kept",)


def test_a_comment_runs_to_a_line_end_as_java_reads_one():
    # Java ends a line at CR, LF or CR LF; a NEL (a Latin-1 byte of a properties file) or U+2028 does not end it.
    held = unit("app", [], {
        "lib.jar!/META-INF/services/org.lib.Api": "# retired\u2028org.lib.Retired\rorg.lib.Current\r\n"
                                                  "org.lib.Joined\u2028org.lib.Other\n",
        "app.war!/WEB-INF/classes/app.properties": "! old\x85handler=org.lib.Skipped\rhandler=org.lib.Kept\n"})
    assert held.resources["META-INF/services/org.lib.Api"] == ("org.lib.Current",)
    assert held.resources["app.properties"] == ("org.lib.Kept",)


# ---- the graph and its search -----------------------------------------------------------------------------------

def test_a_path_confirmed_by_bytecode_runs_through_the_calls():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/Facade", "parse"),))])
    lib = unit("lib.jar", [make_class("org/lib/Facade", calls=(("org/lib/FlawedParser", "run"),)),
                           make_class("org/lib/FlawedParser"), make_class("org/lib/UnusedCodec")])
    graph = program(app, lib)
    graph.search()
    assert [s["class"] for s in graph.chain("org/lib/FlawedParser")] == ["com.acme.App", "org.lib.Facade", "org.lib.FlawedParser"]
    assert {s.get("evidence") for s in graph.chain("org/lib/FlawedParser")[1:]} == {"bytecode"}
    assert graph.chain("org/lib/Facade")[1]["how"] == "calls parse"
    assert "org/lib/UnusedCodec" not in graph.best


def test_a_subtype_is_reached_through_the_code_that_creates_it_and_otherwise_only_on_condition():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/Codecs", "codec"),),
                                  interface_calls=(("org/lib/Codec", "decode"),))])
    lib = unit("lib.jar", [make_class("org/lib/Codec", interface=True),
                           make_class("org/lib/Codecs", new=("org/lib/SafeCodec",)),
                           make_class("org/lib/SafeCodec", interfaces=("org/lib/Codec",), declares=("decode",)),
                           make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",)),
                           # Neither runs on a call of decode: one does not override it, the other cannot be made.
                           make_class("org/lib/QuietCodec", interfaces=("org/lib/Codec",)),
                           make_class("org/lib/AbstractCodec", interfaces=("org/lib/Codec",), declares=("decode",),
                                      abstract=True)])
    graph = program(app, lib)
    graph.search()
    assert [(s["class"], s.get("how")) for s in graph.chain("org/lib/SafeCodec")] == [
        ("com.acme.App", None), ("org.lib.Codecs", "calls codec"), ("org.lib.SafeCodec", "creates it")]
    # Nothing creates FlawedCodec: App's call of Codec.decode runs it only if something outside the analysis does.
    assert "org/lib/FlawedCodec" not in graph.best
    graph.search_assuming()
    chain = graph.chain("org/lib/FlawedCodec", assumed=True)
    assert [(s["class"], s.get("evidence")) for s in chain] == [("com.acme.App", None),
                                                                ("org.lib.FlawedCodec", "type_hierarchy")]
    assert chain[-1]["how"].startswith("calls Codec.decode through dispatch, which this subtype overrides")
    assert "org/lib/QuietCodec" not in graph.assumed and "org/lib/AbstractCodec" not in graph.assumed
    assert graph.assumed["org/lib/SafeCodec"][0][0] == 0


def test_what_a_call_through_dispatch_may_run_is_looked_for_in_every_jar_that_has_it():
    """Of a type that was not delivered nothing is known: a call of it leads nowhere."""
    app = unit("app", [make_class("com/acme/App", interface_calls=(("org/lib/Codec", "decode"), ("org/gone/Api", "decode")))])
    jars = [unit(f"{name}.jar", [make_class(f"org/lib/{name}", interfaces=("org/lib/Codec",), declares=("decode",))]) for name in ("One", "Two", "Three", "Four")]
    graph = program(app, unit("api.jar", [make_class("org/lib/Codec", interface=True)]), *jars,
                    unit("other.jar", [make_class("org/lib/Other", interfaces=("org/gone/Api",), declares=("decode",))]))
    graph.search_assuming()
    assert sorted(graph.assumed.keys() - graph.best.keys()) == ["org/lib/Four", "org/lib/One", "org/lib/Three", "org/lib/Two"]


def test_what_a_deserializer_could_make_run_is_serializable_and_can_be_made():
    lib = unit("lib.jar", [make_class("org/lib/State", interfaces=("java/io/Serializable",)), make_class("org/lib/Below", "org/lib/State"),
                           make_class("org/lib/Shape", interfaces=("java/io/Serializable",), abstract=True), make_class("org/lib/Round", "org/lib/Shape"),
                           make_class("org/lib/Idea", interfaces=("java/io/Serializable",), abstract=True), make_class("org/lib/Plain")])
    graph = program(unit("app", [make_class("com/acme/App")]), lib)
    assert [name for name in sorted(lib.classes) if graph.serializable(name)] == [f"org/lib/{name}" for name in ("Below", "Round", "Shape", "State")]


def test_the_classes_reached_that_use_reflection_are_known_when_the_ways_are_let_go_of():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/Loader", "load"),))])
    graph = program(app, unit("lib.jar", [make_class("org/lib/Loader", calls=(("java/lang/Class", "forName"),)),
                                          make_class("org/lib/Unused", calls=(("java/lang/Class", "forName"),))]))
    graph.search()
    graph.forget_ways()
    assert (graph.reached, graph.reflective) == (2, ["org/lib/Loader"])


@pytest.mark.parametrize("order", [1, -1])
def test_of_the_ways_with_a_class_assumed_the_nearest_of_all_applications_is_told(order):
    codec = {"interface_calls": (("org/lib/Codec", "decode"),)}
    lib = unit("lib.jar", [make_class("org/lib/Codec", interface=True), make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",))])
    wars = [Program({"loose:a": located("a.war", {"a.war!/App.class": make_class("com/acme/App", calls=(("com/acme/Next", "run"),)),
                                                  "a.war!/Next.class": make_class("com/acme/Next", **codec)}), "lib": lib},
                    {"loose:a": {"com/acme/App"}}, scope="a.war", web=True),
            Program({"loose:b": located("b.war", {"b.war!/App.class": make_class("com/acme/App", **codec)}), "lib": lib}, {"loose:b": None}, scope="b.war", web=True)]
    found, _ = annotated(Delivery(wars[::order]), {"text": "A flaw in FlawedCodec."}, held=("org/lib/Codec", "org/lib/FlawedCodec"), unit_key="lib")
    assert found["finding"] == "no_path_found" and found["searched"]["applications"] == 2
    assert (found["if_created"]["application"], len(found["if_created"]["chain"])) == ("b.war", 2)


def test_a_longer_way_that_assumes_less_is_the_better_one():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/A", "run"),), interface_calls=(("org/lib/Task", "run"),))])
    lib = unit("lib.jar", [make_class("org/lib/A", calls=(("org/lib/B", "run"),)), make_class("org/lib/B", calls=(("org/lib/C", "run"),)),
                           make_class("org/lib/C", interface_calls=(("org/lib/Codec", "decode"),)),
                           make_class("org/lib/Task", interface=True), make_class("org/lib/Codec", interface=True),
                           make_class("org/lib/Job", interfaces=("org/lib/Task",), declares=("run",), interface_calls=(("org/lib/Codec", "decode"),)),
                           make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",))])
    graph = program(app, lib)
    graph.search_assuming()
    assert [step["class"].rsplit(".", 1)[1] for step in graph.chain("org/lib/FlawedCodec", assumed=True)] == ["App", "A", "B", "C", "FlawedCodec"]
    assert graph.assumptions("org/lib/FlawedCodec") == [["org/lib/FlawedCodec"]] and graph.assumptions("org/lib/Job") == [["org/lib/Job"]]


def test_behind_a_class_assumed_a_longer_way_beats_a_shorter_one_with_another_assumed():
    app = unit("app", [make_class("com/acme/App", interface_calls=(("org/lib/Task", "run"),))])
    lib = unit("lib.jar", [make_class("org/lib/Task", interface=True), make_class("org/lib/Codec", interface=True),
                           make_class("org/lib/Job", interfaces=("org/lib/Task",), declares=("run",), calls=(("org/lib/A", "run"),),
                                      interface_calls=(("org/lib/Codec", "decode"),)),
                           make_class("org/lib/A", calls=(("org/lib/B", "run"),)), make_class("org/lib/B", calls=(("org/lib/FlawedCodec", "decode"),)),
                           make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",))])
    graph = program(app, lib)
    graph.search_assuming()
    assert [step["class"].rsplit(".", 1)[1] for step in graph.chain("org/lib/FlawedCodec", assumed=True)] == ["App", "Job", "A", "B", "FlawedCodec"]
    assert graph.assumptions("org/lib/FlawedCodec") == [["org/lib/Job"]]


def test_a_class_loaded_by_its_name_is_reached_as_an_inference_from_a_name():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/Lookups", "lookup"), ("org/lib/Lookup", "find")))])
    lib = unit("lib.jar", [make_class("org/lib/Lookup", interface=True),
                           make_class("org/lib/Lookups", strings=("org.lib.JndiLookup",)),
                           make_class("org/lib/JndiLookup", interfaces=("org/lib/Lookup",))])
    graph = program(app, lib)
    graph.search()
    step = graph.chain("org/lib/JndiLookup")[-1]
    assert (step["evidence"], step["how"]) == ("name_rule", 'is named by its string constant "org.lib.JndiLookup"')
    assert reachability.EVIDENCE[reachability._grade(graph.best["org/lib/JndiLookup"][0])] == "name_rule"


def test_an_api_bound_to_its_implementation_by_a_service_file_and_a_class_literal_is_followed():
    # log4j-api finds log4j-core's context factory through a provider, which takes Log4jContextFactory.class.
    app = unit("app", [make_class("com/acme/App", calls=(("org/api/LogManager", "getLogger"),))])
    api = unit("api.jar", [make_class("org/api/LogManager", calls=(("org/api/Provider", "load"),)),
                           make_class("org/api/Provider"), make_class("org/api/Factory", interface=True)])
    core = unit("core.jar", [make_class("org/core/CoreProvider", super_name="org/api/Provider",
                                        literals=("org/core/ContextFactory",)),
                             make_class("org/core/ContextFactory", interfaces=("org/api/Factory",))],
                {"core.jar!/META-INF/services/org.api.Provider": "org.core.CoreProvider\n"})
    graph = program(app, api, core)
    graph.search()
    assert [(s["class"], s.get("evidence")) for s in graph.chain("org/core/ContextFactory")] == [
        ("com.acme.App", None), ("org.api.LogManager", "bytecode"), ("org.api.Provider", "bytecode"),
        ("org.core.CoreProvider", "name_rule"), ("org.core.ContextFactory", "name_rule")]
    assert graph.chain("org/core/ContextFactory")[-1]["how"] == "its class literal (ContextFactory.class) is taken"


def test_the_cheapest_path_is_the_one_with_the_fewest_inferences_not_the_fewest_steps():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/A", "a"),), strings=("org.lib.FlawedParser",))])
    lib = unit("lib.jar", [make_class("org/lib/A", calls=(("org/lib/B", "b"),)),
                           make_class("org/lib/B", calls=(("org/lib/FlawedParser", "run"),)), make_class("org/lib/FlawedParser")])
    graph = program(app, lib)
    graph.search()
    assert [s["class"] for s in graph.chain("org/lib/FlawedParser")] == ["com.acme.App", "org.lib.A", "org.lib.B",
                                                                    "org.lib.FlawedParser"]


def test_each_step_says_which_copy_of_a_class_it_is_read_from():
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/Facade", "parse"),))])
    old, new = (unit(label, [make_class("org/lib/Facade", calls=(("org/lib/FlawedParser", "run"),)),
                             make_class("org/lib/FlawedParser")]) for label in ("lib-1.0.jar", "lib-1.1.jar"))
    graph = Program({LOOSE: app, "old": old, "new": new}, {LOOSE: None})
    graph.search()
    # The component's own copy of the target; the other version's is only also there.
    assert [(s["in"], s.get("also_in")) for s in graph.chain("org/lib/FlawedParser", own=["new"])][1:] == [
        ("lib-1.0.jar", ["lib-1.1.jar"]), ("lib-1.1.jar", ["lib-1.0.jar"])]
    assert graph.chain("org/lib/FlawedParser", own=["old"])[-1]["in"] == "lib-1.0.jar"
    assert graph.chain("org/lib/FlawedParser")[0]["in"] == "com/acme/App.class"


def test_web_xml_declares_entry_points_and_other_application_files_only_suggest_them():
    app = unit("app", [], {
        "shop.war!/WEB-INF/web.xml": "<web-app><servlet><servlet-class>org.lib.DispatcherServlet</servlet-class>"
                                     "<init-param><param-value>org.lib.ContextClass</param-value></init-param>"
                                     "</servlet></web-app>"})
    lib = unit("lib.jar", [make_class("org/lib/DispatcherServlet"), make_class("org/lib/ContextClass")])
    graph = program(app, lib)
    # The container creates what web.xml declares: an inference from a file, as is a class it merely names.
    assert graph.entries["org/lib/DispatcherServlet"] == Entry("servlet declared in web.xml", inferred=True,
                                                               source="app!/WEB-INF/web.xml")
    assert graph.entries["org/lib/ContextClass"] == Entry("named in an application file", inferred=True,
                                                          source="app!/WEB-INF/web.xml")
    graph.search()
    assert graph.best["org/lib/DispatcherServlet"][0] == (0, 1, 0)
    assert graph.best["org/lib/ContextClass"][0] == (0, 1, 0)


def test_a_library_s_servlets_and_initializers_are_entry_points_only_in_a_war():
    app = unit("app", [make_class("com/acme/App")])
    lib = unit("lib.jar", [make_class("org/lib/Console", annotations=("Ljavax/servlet/annotation/WebServlet;",)),
                           make_class("org/lib/Boot"), make_class("org/lib/Fragment"), make_class("org/lib/Plain"),
                           make_class("org/lib/Bundled")], {
        "lib.jar!/META-INF/services/javax.servlet.ServletContainerInitializer": "# org.lib.Plain\norg.lib.Boot\n",
        "lib.jar!/META-INF/web-fragment.xml": "<web-fragment><filter><filter-class>org.lib.Fragment</filter-class>"
                                              "</filter></web-fragment>",
        "lib.jar!/META-INF/web.xml": "<web-app><servlet><servlet-class>org.lib.Bundled</servlet-class></servlet>"
                                     "</web-app>"})
    inferred = {name: (entry.kind, entry.source) for name, entry in program(app, lib, web=True).entries.items()
                if entry.inferred}
    assert inferred == {
        "org/lib/Console": ("servlet annotation in a library", "lib.jar"),
        "org/lib/Boot": ("ServletContainerInitializer",
                         "lib.jar!/META-INF/services/javax.servlet.ServletContainerInitializer"),
        "org/lib/Fragment": ("filter declared in web-fragment.xml", "lib.jar!/META-INF/web-fragment.xml")}
    assert list(program(app, lib).entries) == ["com/acme/App"]


def test_an_application_class_is_an_entry_point_of_the_kind_its_annotations_give():
    app = unit("app", [make_class("com/acme/Orders", annotations=("Lorg/springframework/web/bind/annotation/"
                                                                   "RestController;",)),
                       make_class("com/acme/Main", main=True), make_class("com/acme/Plain"),
                       make_class("com/acme/Hook", super_name="javax/servlet/http/HttpServlet")])
    kinds = {name: entry.kind for name, entry in program(app).entries.items()}
    assert kinds == {"com/acme/Orders": "Spring request mapping", "com/acme/Main": "main method",
                     "com/acme/Plain": "application class", "com/acme/Hook": "servlet API type"}


def test_match_classes_by_full_name_nested_relocated_or_simple_name():
    held = ["org/lib/FlawedParser", "org/lib/FlawedParser$Inner", "shaded/org/lib/FlawedParser",
            "shaded/org/lib/FlawedParser$Inner", "org/other/JndiLookup", "org/lib/Fla"]
    assert match_classes(["org.lib.FlawedParser"], held) == [
        "org/lib/FlawedParser", "org/lib/FlawedParser$Inner", "shaded/org/lib/FlawedParser",
        "shaded/org/lib/FlawedParser$Inner"]
    assert match_classes(["jndilookup"], held) == ["org/other/JndiLookup"]
    assert match_classes(["org.lib.FlawedParser$Inner"], held) == ["org/lib/FlawedParser$Inner",
                                                                   "shaded/org/lib/FlawedParser$Inner"]
    assert match_classes(["FlawedParser$Inner"], held) == match_classes(["Inner"], held) == [
        "org/lib/FlawedParser$Inner", "shaded/org/lib/FlawedParser$Inner"]


# ---- annotation -------------------------------------------------------------------------------------------------

LIB = "pkg:maven/org.lib/lib@1.0"


def annotated(graph, advisory, held=("org/lib/Facade", "org/lib/FlawedParser", "org/lib/UnusedCodec"), reader=None,
              ecosystem="maven", unit_key="lib0", log=None):
    table = {"CVE-1": {"affects": {LIB: {"fixed": ["1.1"]}}}}
    delivery = Delivery([graph]) if isinstance(graph, Program) else graph
    summary = annotate(delivery, table, [{"purl": LIB, "ecosystem": ecosystem}],
                       lambda item: {unit_key: set(held)} if held else {}, {"CVE-1": advisory}, reader, log)
    return table["CVE-1"]["affects"][LIB]["reachability"], summary


def library_graph(**app):
    app = unit("app", [make_class("com/acme/App", **(app or {"calls": (("org/lib/Facade", "parse"),)}))])
    lib = unit("lib.jar", [make_class("org/lib/Facade", calls=(("org/lib/FlawedParser", "run"),)),
                           make_class("org/lib/FlawedParser"), make_class("org/lib/UnusedCodec")])
    return program(app, lib)


def test_a_finding_whose_named_class_is_called_gets_a_potential_path_and_keeps_its_counts():
    found, summary = annotated(library_graph(), {"text": "A flaw in FlawedParser lets an attacker run code."})
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert found["target"] == "org.lib.FlawedParser" and found["targets_from"] == ["the advisory's text"]
    assert found["entry"] == {"class": "com.acme.App", "kind": "application class", "in": "com/acme/App.class"}
    assert found["application"] == "classes in no war or Spring Boot jar"
    assert found["judged"] == reachability.JUDGED and "not judged" in found["judged"]
    assert reachability.brief(found) == ("potential path (bytecode): App → Facade → FlawedParser [2 steps]; the "
                                         "component is as identified; not judged: whether input reaches it, "
                                         "privileges, configuration, environment")
    assert summary == {"pairs": 1, "potential_path": 1, "no_path_found": 0, "not_analysed": 0,
                       "not_analysed_share": 0.0, "not_analysed_by_reason": {}, "no_target_because": {}, "paths_by_evidence": {"bytecode": 1},
                       "no_path_found_if_created": 0, "no_path_found_fix_incomplete": 0, "fix_partly_unread": 0,
                       "targets_partly_searched": 0, "applications_partly_searched": 0}


@pytest.mark.parametrize("split", [True, False])
def test_a_multi_release_jar_s_versions_of_a_class_are_copies_and_a_step_only_some_make_is_inferred(split):
    # As one Java runs it, the base A calls B, whose base version calls nothing; the Java 17 B calls FlawedParser,
    # but the Java 17 A calls nothing. No Java runs App → A → B → FlawedParser in its code alone.
    to_b, to_flawed = (("org/lib/B", "run"),), (("org/lib/FlawedParser", "run"),)
    lib = Unit("lib.jar")
    for prefix, calls in (("", {"A": to_b, "B": () if split else to_flawed}),
                          ("META-INF/versions/17/", {"A": () if split else to_b, "B": to_flawed})):
        for name, called in calls.items():
            lib.take(f"{prefix}org/lib/{name}.class", make_class(f"org/lib/{name}", calls=called))
    lib.take("org/lib/FlawedParser.class", make_class("org/lib/FlawedParser"))
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/A", "run"),))])
    found, _ = annotated(program(app, lib), {"text": "A flaw in FlawedParser lets an attacker run code."},
                         held=("org/lib/A", "org/lib/B", "org/lib/FlawedParser"))
    assert found["finding"] == "potential_path"
    assert [s["class"] for s in found["chain"]] == ["com.acme.App", "org.lib.A", "org.lib.B", "org.lib.FlawedParser"]
    assert found["evidence"] == ("name_rule" if split else "bytecode")
    hows = " ".join(s.get("how", "") for s in found["chain"])
    assert ("in its copy at org/lib/A.class in lib.jar; not every copy" in hows) is split
    assert ("in its copy at META-INF/versions/17/org/lib/B.class in lib.jar; not every copy" in hows) is split


def test_an_entry_point_inferred_from_a_file_is_said_so():
    app = unit("app", [], {"app!/WEB-INF/web.xml": "<servlet-class>org.lib.Facade</servlet-class>"})
    graph = program(app, unit("lib.jar", [make_class("org/lib/Facade", calls=(("org/lib/FlawedParser", "run"),)),
                                          make_class("org/lib/FlawedParser")]))
    found, _ = annotated(graph, {"text": "A flaw in FlawedParser."})
    assert found["evidence"] == "name_rule"
    assert found["entry"] == {"class": "org.lib.Facade", "kind": "servlet declared in web.xml", "in": "lib.jar",
                              "inferred_from": "app!/WEB-INF/web.xml"}


def test_no_path_found_states_what_was_searched_and_never_that_it_is_safe():
    found, _ = annotated(library_graph(), {"text": "A flaw in UnusedCodec."})
    assert found["finding"] == "no_path_found" and found["targets"] == ["org.lib.UnusedCodec"]
    assert found["searched"] == {"applications": 1, "entry_classes": 1, "classes_reached": 3, "classes": 4}
    assert "not proof it cannot be exploited" in reachability.brief(found)
    assert "does not mean the flaw cannot be exploited" in reachability.FINDINGS["no_path_found"]
    assert "if_created" not in found and found["judged"] == reachability.JUDGED


def test_no_path_found_says_which_subtype_would_have_to_be_created_for_one():
    app = unit("app", [make_class("com/acme/App", interface_calls=(("org/lib/Codec", "decode"),))])
    lib = unit("lib.jar", [make_class("org/lib/Codec", interface=True),
                           make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",))])
    found, summary = annotated(program(app, lib), {"text": "A flaw in FlawedCodec."}, held=("org/lib/FlawedCodec",))
    assert found["finding"] == "no_path_found" and summary["no_path_found_if_created"] == 1
    assert found["if_created"]["target"] == "org.lib.FlawedCodec"
    assert found["if_created"]["assumes"] == [["org.lib.FlawedCodec"]]
    assert [s.get("evidence") for s in found["if_created"]["chain"]] == [None, "type_hierarchy"]
    assert "a path if FlawedCodec were created outside the analysis" in reachability.brief(found)


def test_each_application_is_searched_on_its_own():
    lib = unit("lib.jar", [make_class("org/lib/Facade", calls=(("org/lib/FlawedParser", "run"),)),
                           make_class("org/lib/FlawedParser")])
    calling = unit("a.war", [make_class("com/acme/Shop", calls=(("org/lib/Facade", "parse"),))])
    quiet = unit("b.war", [make_class("com/acme/Admin")])
    shop = Program({"loose:a": calling, "lib": lib}, {"loose:a": None}, scope="a.war", web=True)
    admin = Program({"loose:b": quiet, "lib": lib}, {"loose:b": None}, scope="b.war", web=True)
    found, _ = annotated(Delivery([shop, admin]), {"text": "A flaw in FlawedParser."}, unit_key="lib")
    assert (found["finding"], found["application"]) == ("potential_path", "a.war")
    assert found["applications"] == {"with_path": ["a.war"], "without_path": ["b.war"]}
    # One war's code cannot call the classes of another: the library only in b.war has no path.
    only_admin = Program({"loose:b": quiet, "lib": lib}, {"loose:b": None}, scope="b.war", web=True)
    shop_alone = Program({"loose:a": calling}, {"loose:a": None}, scope="a.war", web=True)
    found, _ = annotated(Delivery([shop_alone, only_admin]), {"text": "A flaw in FlawedParser."}, unit_key="lib")
    assert found["finding"] == "no_path_found" and found["searched"]["applications"] == 1


def _shared_libraries():
    """Two jars that hold a class each has, and what calls and extends what in them."""
    return {
        "one": unit("one.jar", [make_class("org/lib/Facade", calls=(("org/lib/Codec", "make"),),
                                           interface_calls=(("org/lib/Codec", "decode"),)),
                                make_class("org/lib/Codec", interface=True),
                                make_class("org/lib/PlainCodec", interfaces=("org/lib/Codec",), declares=("decode",)),
                                make_class("org/lib/Twice", calls=(("org/lib/PlainCodec", "run"),))],
                    {"META-INF/services/org.lib.Codec": "org.lib.PlainCodec\n"}),
        "two": unit("two.jar", [make_class("org/lib/Twice"),
                                make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",),
                                           calls=(("org/lib/Twice", "run"),))])}


def _wars():
    calling = make_class("com/acme/App", calls=(("org/lib/Facade", "parse"),))
    return {"a.war": {"com/acme/App": calling},
            # This one has its own copy of a class of the libraries, which extends nothing.
            "b.war": {"com/acme/App": calling, "org/lib/FlawedCodec": make_class("org/lib/FlawedCodec")},
            "c.war": {"com/acme/App": calling, "org/lib/Twice": make_class("org/lib/Twice", interfaces=("org/lib/Codec",))}}


def _war(name, classes, libraries, **more):
    own = located(name, {f"{name}!/WEB-INF/classes/{each}.class": data for each, data in classes.items()})
    return Program({f"loose:{name}": own, **libraries}, {f"loose:{name}": None}, scope=name, web=True, **more)


def _graph(graph):
    graph.search_assuming()
    return {"copies": {name: [key for key, _ in held] for name, held in graph.copies.items()},
            "subtypes": {name: list(names) for name, names in graph.subtypes.items() if names},
            "shadowed": graph.shadowed, "services": graph.services, "entries": graph.entries,
            "chains": {name: graph.chain(name) for name in sorted(graph.best)},
            "assumed": {name: graph.chain(name, assumed=True) for name in sorted(graph.assumed)}}


def test_applications_that_share_their_jars_have_the_graphs_they_have_alone():
    alone = {name: _graph(_war(name, classes, _shared_libraries())) for name, classes in _wars().items()}
    assert alone["a.war"]["subtypes"]["org/lib/Codec"] == ["org/lib/PlainCodec", "org/lib/FlawedCodec"]
    assert alone["b.war"]["subtypes"]["org/lib/Codec"] == ["org/lib/PlainCodec"]
    assert alone["c.war"]["subtypes"]["org/lib/Codec"] == ["org/lib/PlainCodec", "org/lib/FlawedCodec", "org/lib/Twice"]
    assert [len(alone[name]["assumed"]["org/lib/FlawedCodec"]) for name in alone] == [3, 1, 3]
    for order in (list(alone), list(alone)[::-1]):
        libraries, parts = _shared_libraries(), {}
        graphs = {name: _war(name, _wars()[name], libraries, parts=parts) for name in order}
        assert {name: _graph(graphs[name]) for name in order} == alone
        # What the jars hold is there once, whichever application asks.
        assert set(parts) == {"one", "two", *(f"loose:{name}" for name in order)}
        assert graphs["a.war"].copies["org/lib/Facade"] is graphs["b.war"].copies["org/lib/Facade"]


def test_the_steps_of_a_class_are_put_into_words_once_for_all_the_ways_that_go_through_it(monkeypatch):
    names = [f"org/lib/Flawed{number}" for number in range(40)]
    # Of two ways of naming a class the first is told, as a search takes that.
    app = make_class("com/acme/App", calls=[(name, "run") for name in names], interfaces=(names[0],))
    graph = program(unit("app", [app]), unit("lib.jar", [make_class(name) for name in names]))
    told, edges = [], Program.edges
    monkeypatch.setattr(Program, "edges", lambda self, name, *how, **more: told.append(name) or edges(self, name, *how, **more))
    graph.search_assuming()
    told.clear()
    ways = {name: graph.chain(name) for name in names}
    assert told == ["com/acme/App"] and all([step.get("how") for step in way] == [None, "calls run"] for way in ways.values())
    # What is kept of a large delivery has a bound.
    for number in range(3 * reachability.STEPS_TOLD_MAX):
        graph._steps_told(names[number % len(names)])
    assert len(graph._told) == reachability.STEPS_TOLD_MAX


def test_an_application_whose_ways_were_let_go_of_finds_them_again():
    graph = _war("a.war", _wars()["a.war"], _shared_libraries())
    before = _graph(graph)
    reached = graph.reached
    graph.forget_ways()
    assert not graph.best and not graph.assumed and not graph._told and graph.searched and graph.reached == reached == len(before["chains"])
    assert _graph(graph) == before


def test_a_better_way_found_later_goes_on_from_the_classes_reached_without_assuming_anything():
    # Codec.decode is called by a class three steps from the entry and by one a single step from it, which comes later in
    # the alphabet: the way with a class assumed is the shorter one.
    lib = unit("lib.jar", [make_class("org/lib/A1", calls=(("org/lib/A2", "run"),)),
                           make_class("org/lib/A2", interface_calls=(("org/lib/Codec", "decode"),)),
                           make_class("org/lib/Z1", interface_calls=(("org/lib/Codec", "decode"),)),
                           make_class("org/lib/Codec", interface=True),
                           make_class("org/lib/FlawedCodec", interfaces=("org/lib/Codec",), declares=("decode",),
                                      calls=(("org/lib/Behind", "run"),)),
                           make_class("org/lib/Behind")])
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/A1", "run"), ("org/lib/Z1", "run")))])
    graph = program(app, lib)
    graph.search_assuming()
    assert [step["class"] for step in graph.chain("org/lib/Behind", assumed=True)] == [
        "com.acme.App", "org.lib.Z1", "org.lib.FlawedCodec", "org.lib.Behind"]
    assert graph.assumptions("org/lib/Behind") == [["org/lib/FlawedCodec"]]
    assert "org/lib/Behind" not in graph.best


def test_an_application_is_let_go_of_before_the_next_is_searched(monkeypatch):
    libraries, parts = _shared_libraries(), {}
    graphs = [_war(name, classes, libraries, parts=parts) for name, classes in _wars().items()]
    held = []
    search = Program.search

    def searching(self):
        held.append([bool(each.best) for each in graphs if each is not self])
        search(self)
    monkeypatch.setattr(Program, "search", searching)
    found, _ = annotated(Delivery(graphs), {"text": "A flaw in FlawedCodec."}, held=("org/lib/FlawedCodec",), unit_key="two")
    assert len(held) >= len(graphs) and not any(map(any, held))
    assert found["finding"] == "no_path_found" and found["if_created"]["application"] == "a.war"
    # The second has a class of that name of its own: there was nothing to search it for.
    assert not any(graph.best for graph in graphs) and [graph.reached > 0 for graph in graphs] == [True, False, True]


def test_a_long_search_says_how_far_it_has_come(tmp_path, monkeypatch):
    monkeypatch.setattr(progress, "SAID_EVERY", 0.0)
    libraries, said = _shared_libraries(), []
    reader = FixReader(Net(cache_dir=tmp_path, transport=ScriptedTransport({"/commit/": DIFF}), sleep=lambda s: None), log=said.append)
    annotated(library_graph(), {"references": [COMMIT], "text": "A flaw."}, reader=reader)
    annotated(Delivery([_war(name, classes, libraries) for name, classes in _wars().items()]), {"text": "A flaw in FlawedCodec."},
              held=("org/lib/FlawedCodec",), unit_key="two", log=said.append)
    assert [line for line in said if line.endswith((" read", " searched"))] == ["reachability: 1 of 1 diffs read", *(
        f"reachability: {done} of 3 applications searched" for done in (1, 2))]     # one has a class of that name of its own


def test_the_reached_target_s_evidence_is_the_path_s():
    # In a.war, the application's class of the target's name: no step, inferred. In b.war, the calls.
    lib = unit("lib.jar", [make_class("org/lib/Facade", calls=(("org/lib/FlawedParser", "run"),)),
                           make_class("org/lib/FlawedParser")])
    named = unit("a.war", [make_class("org/lib/FlawedParser")])
    calling = unit("b.war", [make_class("com/acme/Shop", calls=(("org/lib/Facade", "parse"),))])
    first = Program({"loose:a": named, "lib": lib}, {"loose:a": None}, scope="a.war", web=True)
    second = Program({"loose:b": calling, "lib": lib}, {"loose:b": None}, scope="b.war", web=True)
    found, _ = annotated(Delivery([first, second]), {"text": "A flaw in FlawedParser."}, unit_key="lib")
    assert (found["evidence"], found["application"]) == ("bytecode", "b.war")
    assert found["reached"] == [{"class": "org.lib.FlawedParser", "evidence": "bytecode"}]


@pytest.mark.parametrize("case, expected", [
    ("not java", "not_java"), ("turned off", "turned_off"), ("no application", "no_application_code"),
    ("unreadable", "application_unreadable"), ("classes unknown", "classes_unknown"), ("no target", "no_target")])
def test_each_reason_not_to_analyse(case, expected):
    broken = Unit("app")
    broken.take("com/acme/App.class", b"\xca\xfe\xba\xbe")
    graph = {"turned off": None,
             "no application": Program({"lib0": unit("lib.jar", [make_class("org/lib/FlawedParser")])}, {}),
             "unreadable": Program({LOOSE: broken, "lib0": unit("lib.jar", [make_class("org/lib/FlawedParser")])},
                                   {LOOSE: None})}.get(case, library_graph())
    found, summary = annotated(graph, {"text": "A flaw in FlawedParser." if case != "no target" else "A flaw."},
                               held=() if case == "classes unknown" else ("org/lib/FlawedParser",),
                               ecosystem="npm" if case == "not java" else "maven")
    kind = {"no_target_because": "nothing_cited"} if expected == "no_target" else {}
    assert found == {"finding": "not_analysed", "reason_code": expected, **kind,
                     "reason": reachability.why_not(expected, kind.get("no_target_because")), "judged": reachability.JUDGED_NOTHING}
    assert found["reason"].startswith(reachability.NOT_ANALYSED[expected])
    assert summary["not_analysed_by_reason"] == {expected: 1} and summary["not_analysed_share"] == 1.0


def test_the_target_the_chain_leads_to_is_among_the_targets_listed():
    targets = [f"org/lib/T{i:02}" for i in range(30)]
    shown = reachability._listed(targets, "org/lib/T25")
    assert len(shown) == reachability.LISTED and shown[-1] == "org.lib.T25" and shown[0] == "org.lib.T00"


DIFF = (b"diff --git a/src/main/java/org/lib/FlawedParser.java b/src/main/java/org/lib/FlawedParser.java\n"
        b"--- a/src/main/java/org/lib/FlawedParser.java\n+++ b/src/main/java/org/lib/FlawedParser.java\n@@ -1 +1 @@\n-a\n+b\n"
        b"diff --git a/src/test/java/org/lib/FlawedParserTest.java b/src/test/java/org/lib/FlawedParserTest.java\n")
COMMIT = "https://github.com/org-lib/lib/commit/0123456789abcdef0123456789abcdef01234567"


def commit(n):
    return f"https://github.com/org-lib/lib/commit/{n:040x}"


def test_the_fix_commit_gives_the_targets_and_is_read_once_then_from_the_cache(tmp_path):
    transport = ScriptedTransport({"/commit/0123456789abcdef": DIFF})
    reader = FixReader(Net(cache_dir=tmp_path, transport=transport, sleep=lambda s: None))
    found, _ = annotated(library_graph(), {"cves": ["CVE-1"], "references": [COMMIT], "text": "A flaw."},
                         reader=reader)
    assert found["targets_from"] == ["fix commits (cited, none marked as the fix)"]
    assert found["target"] == "org.lib.FlawedParser"
    assert found["fix"] == {"read": [COMMIT]}
    assert [url for _, url, _ in transport.calls] == [COMMIT + ".diff"]
    offline = FixReader(Net(cache_dir=tmp_path, offline=True, transport=None))
    again, _ = annotated(library_graph(), {"cves": ["CVE-1"], "references": [COMMIT], "text": "A flaw."},
                         reader=offline)
    assert again == found


def test_a_fix_that_cannot_be_read_is_said_so_and_the_text_still_counts(tmp_path):
    reader = FixReader(Net(cache_dir=tmp_path, offline=True, transport=None))
    found, _ = annotated(library_graph(), {"cves": ["CVE-1"], "references": [COMMIT], "text": "A flaw in FlawedParser."},
                         reader=reader)
    assert found["finding"] == "potential_path"
    assert found["fix"] == {"not_read": [{"url": COMMIT, "reason": "not in the offline cache"}]}


@pytest.mark.parametrize("answer", [b"<!DOCTYPE html><html>rate limit</html>", (206, DIFF[:40])])
def test_an_answer_that_is_not_the_whole_diff_is_neither_used_nor_kept(tmp_path, answer):
    reader = FixReader(Net(cache_dir=tmp_path, transport=ScriptedTransport({"/commit/": answer}),
                           sleep=lambda s: None))
    found, _ = annotated(library_graph(), {"references": [COMMIT], "text": "A flaw."}, reader=reader)
    assert found["reason_code"] == "no_target" and found["fix"]["not_read"][0]["url"] == COMMIT
    offline = FixReader(Net(cache_dir=tmp_path, offline=True, transport=None))
    again, _ = annotated(library_graph(), {"references": [COMMIT], "text": "A flaw."}, reader=offline)
    assert again["fix"]["not_read"] == [{"url": COMMIT, "reason": "not in the offline cache"}]


def test_a_digest_of_part_of_a_diff_kept_by_an_earlier_version_is_not_used(tmp_path):
    import base64
    import json as json_module
    url = COMMIT + ".diff"
    net = Net(cache_dir=tmp_path, offline=True, transport=None)
    path = net._path("GET", url, None, None, reachability.DIFF_DIGEST)
    path.parent.mkdir(parents=True)
    digest = {"main": [["modified", "src/main/java", "org.lib.FlawedParser"]]}
    path.write_text(json_module.dumps({"url": url, "status": 206, "fetched": time.time(),
                                       "body": base64.b64encode(json_module.dumps(digest).encode()).decode()}))
    found, _ = annotated(library_graph(), {"references": [COMMIT], "text": "A flaw."}, reader=FixReader(net))
    assert found["reason_code"] == "no_target"
    assert found["fix"]["not_read"] == [{"url": COMMIT, "reason": "not in the offline cache"}]


def test_once_github_stops_answering_what_the_cache_has_is_still_read(tmp_path):
    FixReader(Net(cache_dir=tmp_path, transport=ScriptedTransport({"/commit/": DIFF}), sleep=lambda s: None)) \
        ._read(f"org-lib/lib@{99:040x}")
    failing = ScriptedTransport({"/commit/": (500, b"")})
    reader = FixReader(Net(cache_dir=tmp_path, transport=failing, sleep=lambda s: None, retries=1))
    stop = reachability.FIX_FAILURES_TO_STOP
    fix = reader.fix({"references": [commit(n) for n in range(stop + 2)] + [commit(99)]})
    assert len({url for _, url, _ in failing.calls}) == stop
    assert [n["reason"] for n in fix.not_read][stop:] == ["not fetched: GitHub stopped answering"] * 2
    assert fix.read == [commit(99)] and fix.classes == ["org.lib.FlawedParser"]


def test_an_answer_from_the_cache_does_not_set_github_asking_again(tmp_path):
    cached = [commit(90 + n) for n in range(reachability.FIX_FAILURES_TO_STOP + 2)]
    for url in cached:
        FixReader(Net(cache_dir=tmp_path, transport=ScriptedTransport({"/commit/": DIFF}), sleep=lambda s: None)) \
            ._read(url.split("github.com/", 1)[1].replace("/commit/", "@"))
    failing = ScriptedTransport({"/commit/": (500, b"")})
    reader = FixReader(Net(cache_dir=tmp_path, transport=failing, sleep=lambda s: None, retries=1))
    # A failure, an answer from the cache, a failure, and so on.
    interleaved = [url for n, hit in enumerate(cached) for url in (commit(n), hit)]
    reader.fix({"references": interleaved})
    assert len({url for _, url, _ in failing.calls}) == reachability.FIX_FAILURES_TO_STOP


def test_a_fix_that_changed_classes_the_jar_does_not_hold_says_which():
    class Reader:
        def prepare(self, wanted):
            pass

        def fix(self, advisory, **_):
            return reachability.Fix(classes=["org.lib.Elsewhere"], source="fix commits", read=[COMMIT])
    found, _ = annotated(library_graph(), {"text": "A flaw."}, reader=Reader())
    assert found["finding"] == "not_analysed" and found["reason_code"] == "no_target"
    assert found["fix"] == {"read": [COMMIT], "classes_not_in_jar": ["org.lib.Elsewhere"]}


def test_no_path_found_with_fix_commits_not_read_says_the_targets_may_be_incomplete():
    class Reader:
        def prepare(self, wanted):
            pass

        def fix(self, advisory, **_):
            return reachability.Fix(classes=["org.lib.UnusedCodec"], source="fix commits", read=[COMMIT],
                                    not_read=[{"url": commit(1), "reason": "HTTP 500"}])
    found, summary = annotated(library_graph(), {"text": "A flaw."}, reader=Reader())
    assert found["finding"] == "no_path_found" and found["fix_incomplete"].startswith("1 of the 2 fix commits")
    assert summary["no_path_found_fix_incomplete"] == 1
    assert "some fix commits could not be read" in reachability.brief(found)


def test_which_commits_and_pull_requests_are_read():
    reader = FixReader(net=None)
    database = "https://github.com/github/advisory-database/commit/" + "f" * 40
    assert reader._chosen({"references": ["https://github.com/a/b/pull/7", COMMIT, database]}) == (
        ["org-lib/lib@0123456789abcdef0123456789abcdef01234567", "a/b#7"], "cited, none marked as the fix")
    # The ones an advisory types as the fix, when it types any.
    assert reader._chosen({"references": [COMMIT, commit(1)], "fix_references": [commit(1)]}) == (
        [f"org-lib/lib@{1:040x}"], "typed as the fix by the advisory")
    assert reader._chosen({"references": ["https://github.com/a/b/pull/7", database]}) == (["a/b#7"], "cited, none marked as the fix")
    review = "https://github.com/github/advisory-review/pull/12462"
    assert reader._chosen({"references": [None, 7, database, review]}) == ([], "")
    assert fixes.commit_url("a/b#7") == "https://github.com/a/b/pull/7"


def test_the_resource_name_a_class_loader_uses_and_the_application_a_location_is_part_of():
    assert reachability.classpath_name("app.zip!/shop.war!/WEB-INF/classes/spring/beans.xml") == "spring/beans.xml"
    assert reachability.classpath_name("lib.jar!/META-INF/services/org.Api") == "META-INF/services/org.Api"
    assert reachability.scope_of("app.zip!/shop.war!/WEB-INF/lib/x.jar") == ("app.zip!/shop.war", "WEB-INF")
    assert reachability.scope_of("app.ear!/web.war!/WEB-INF/classes/A.class") == ("app.ear!/web.war", "WEB-INF")
    assert reachability.scope_of("boot.jar!/BOOT-INF/lib/x.jar") == ("boot.jar", "BOOT-INF")
    assert reachability.scope_of("site/WEB-INF/classes/A.class") == ("site", "WEB-INF")
    assert reachability.scope_of("release.zip!/lib/x.jar") == (None, None)


def test_a_worst_finding_s_tag_counts_every_component_it_affects():
    from binwitness.output import _reach_tag
    path = {"finding": "potential_path", "evidence": "name_rule"}
    none = {"finding": "no_path_found"}
    idle = {"finding": "not_analysed", "reason_code": "classes_unknown"}

    def finding(*found):
        return {"affects": {f"pkg:maven/a/b{i}@1": {"reachability": f} for i, f in enumerate(found)}}
    assert _reach_tag(finding(none, path)) == "[path: by name in 1 of 2 components]"
    bytecode = {"finding": "potential_path", "evidence": "bytecode"}
    # Each component's evidence counted on its own: the strongest is not lent to the others.
    assert _reach_tag(finding(path, bytecode, none)) == "[path: bytecode in 1, by name in 1 of 3 components]"
    assert _reach_tag(finding(none, {**none, "fix_incomplete": "1 of the 2"})) == \
        "[no path found; some fix commits unread; only partly searched]"
    assert _reach_tag(finding(path)) == "[path: by name]"
    assert _reach_tag(finding(none, idle)) == "[no path found in 1 of 2 components, rest not analysed]"
    assert _reach_tag(finding(none, none)) == "[no path found]"
    assert _reach_tag(finding(idle)) == "[not analysed]"


def test_a_lambda_runs_its_method_and_a_method_handle_only_loaded_is_an_inference():
    lib = unit("lib.jar", [make_class("org/lib/FlawedParser")])

    def judged(**code):
        found, _ = annotated(program(unit("app", [make_class("com/acme/App", **code)]), lib),
                             {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",))
        return found
    found = judged(lambdas=(("org/lib/FlawedParser", "parse"),))
    assert (found["finding"], found["evidence"]) == ("potential_path", "bytecode")
    assert found["chain"][1]["how"].startswith("makes a lambda or method reference of its parse()")
    found = judged(handles=(("org/lib/FlawedParser", "parse"),))
    assert (found["finding"], found["evidence"]) == ("potential_path", "name_rule")
    assert found["chain"][1]["how"] == "loads a method handle of its parse(); no call of it is seen"


def test_dispatch_runs_a_method_of_the_name_and_descriptor_called_on_an_instance_of_a_class_that_has_it():
    def judged(*subtypes):
        app = unit("app", [make_class("com/acme/App", interface_calls=(("org/lib/Codec", "decode"),))])
        lib = unit("lib.jar", [make_class("org/lib/Codec", interface=True), *subtypes])
        found, _ = annotated(program(app, lib), {"text": "A flaw in FlawedCodec."}, held=("org/lib/FlawedCodec",))
        assert found["finding"] == "no_path_found"
        return found.get("if_created")
    flawed = {"name": "org/lib/FlawedCodec", "interfaces": ("org/lib/Codec",)}
    # A method of another descriptor, or a static one of the name, is not what the call runs.
    assert judged(make_class(**flawed, declares=("decode(I)V",))) is None
    assert judged(make_class(**flawed, declares=("static decode",))) is None
    # An abstract class's method runs on an instance of a subclass that inherits it: that is what would be created.
    inherited = make_class("org/lib/PlainCodec", super_name="org/lib/FlawedCodec")
    found = judged(make_class(**flawed, declares=("decode",), abstract=True), inherited)
    assert found["assumes"] == [["org.lib.PlainCodec"]] and "PlainCodec" in found["chain"][-1]["how"]
    # One that overrides it is what would be created; its constructor runs the abstract class's.
    overriding = make_class("org/lib/PlainCodec", super_name="org/lib/FlawedCodec", declares=("decode",))
    assert judged(make_class(**flawed, declares=("decode",), abstract=True), overriding)["assumes"] == [[
        "org.lib.PlainCodec"]]
    assert judged(make_class(**flawed, declares=("decode",), abstract=True)) is None


def test_the_conditional_path_names_its_entry_application_and_a_target_among_those_listed():
    names = [f"FlawedCodec{i:02}" for i in range(reachability.LISTED + 2)]
    app = unit("app", resources={"WEB-INF/web.xml": "<servlet-class>org.lib.Dispatcher</servlet-class>"})
    lib = unit("lib.jar", [make_class("org/lib/Dispatcher", interface_calls=(("org/lib/Codec", "decode"),)),
                           make_class("org/lib/Codec", interface=True),
                           make_class("org/lib/ZedCodec", interfaces=("org/lib/Codec",), declares=("decode",)),
                           *(make_class(f"org/lib/{n}") for n in names)])
    found, _ = annotated(program(app, lib), {"text": f"Flaws in {', '.join(names)} and ZedCodec."},
                         held=[f"org/lib/{n}" for n in [*names, "ZedCodec"]])
    assert found["finding"] == "no_path_found" and found["targets_total"] == len(names) + 1
    conditional = found["if_created"]
    assert conditional["target"] == "org.lib.ZedCodec" and "org.lib.ZedCodec" in found["targets"]
    assert conditional["application"] == "classes in no war or Spring Boot jar"
    assert conditional["entry"] == {"class": "org.lib.Dispatcher", "kind": "servlet declared in web.xml",
                                    "in": "lib.jar", "inferred_from": "app!/WEB-INF/web.xml"}


def located(label, classes):
    """A unit whose classes are read from the locations given, as a scan reads them."""
    held = Unit(label)
    for location, data in classes.items():
        held.take(location, data)
    return held


def test_the_application_s_classes_folder_is_loaded_before_a_jar_holding_a_class_of_the_same_name():
    calling = make_class("com/acme/App", calls=(("org/lib/FlawedParser", "run"),))
    own = located("app", {"a.war!/WEB-INF/classes/com/acme/App.class": make_class("com/acme/App")})
    lib = located("lib.jar", {"com/acme/App.class": calling,
                              "org/lib/FlawedParser.class": make_class("org/lib/FlawedParser")})
    war = Program({"loose:a": own, "lib": lib}, {"loose:a": None}, scope="a.war", web=True)
    found, _ = annotated(war, {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",), unit_key="lib")
    assert found["finding"] == "no_path_found" and war.shadowed == {"com/acme/App": ["lib"]}
    # A jar a parent class loader shares (an EAR's lib/) is not shadowed: which copy is loaded is not known.
    shared = Program({"loose:a": own, "lib": lib}, {"loose:a": None}, scope="a.war", web=True, shared={"lib"})
    found, _ = annotated(shared, {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",), unit_key="lib")
    assert (found["finding"], found["evidence"]) == ("potential_path", "name_rule")
    assert "in its copy in lib.jar; not every copy of it" in found["chain"][1]["how"]
    # A copy that names the target only by a string does not confirm the call another copy makes.
    naming = located("app", {"a.war!/WEB-INF/classes/com/acme/App.class": make_class(
        "com/acme/App", strings=("org.lib.FlawedParser",))})
    shared = Program({"loose:a": naming, "lib": lib}, {"loose:a": None}, scope="a.war", web=True, shared={"lib"})
    found, _ = annotated(shared, {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",), unit_key="lib")
    assert (found["finding"], found["evidence"]) == ("potential_path", "name_rule")
    assert all(step.get("evidence") != "bytecode" for step in found["chain"][1:])
    # When the target itself is shadowed, the component's copy is never loaded.
    flawed = located("app", {"a.war!/WEB-INF/classes/com/acme/App.class": calling,
                             "a.war!/WEB-INF/classes/org/lib/FlawedParser.class": make_class("org/lib/FlawedParser")})
    war = Program({"loose:a": flawed, "lib": lib}, {"loose:a": None}, scope="a.war", web=True)
    found, _ = annotated(war, {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",), unit_key="lib")
    assert (found["reason_code"], found["shadowed_targets"]) == ("target_shadowed", ["org.lib.FlawedParser"])


def test_copies_of_a_class_that_differ_make_a_step_only_some_of_them_make_an_inference():
    app = unit("app", [make_class("com/acme/App")])
    lib = unit("lib.jar", [make_class("com/acme/App", calls=(("org/lib/FlawedParser", "run"),)),
                           make_class("org/lib/FlawedParser")])
    found, _ = annotated(program(app, lib), {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",))
    assert (found["finding"], found["evidence"]) == ("potential_path", "name_rule")
    assert found["chain"][0]["in"] == "lib.jar"
    # The application's class of the target's name is an entry point, not proof that the component's copy runs.
    named = unit("app", [make_class("org/lib/FlawedParser")])
    found, _ = annotated(program(named, unit("lib.jar", [make_class("org/lib/FlawedParser")])),
                         {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",))
    assert (found["finding"], found["evidence"]) == ("potential_path", "name_rule") and "same_name" in found


def test_an_application_not_searched_is_listed_with_why():
    lib = unit("lib.jar", [make_class("org/lib/FlawedParser")])
    broken = Unit("b.war")
    broken.take("com/acme/Admin.class", b"\xca\xfe\xba\xbe")
    shop = Program({"loose:a": unit("a.war", [make_class("com/acme/Shop")]), "lib": lib}, {"loose:a": None},
                   scope="a.war", web=True)
    admin = Program({"loose:b": broken, "lib": lib}, {"loose:b": None}, scope="b.war", web=True)
    delivery = Delivery([shop, admin])
    found, _ = annotated(delivery, {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",),
                         unit_key="lib")
    assert found["finding"] == "no_path_found"
    assert found["applications"] == {"with_path": [], "without_path": ["a.war"], "not_searched": [
        {"application": "b.war", "reason_code": "application_unreadable"}]}
    # Two jars of one name, each with a class that cannot be read at the same place: both are counted.
    twins = [Unit("lib.jar"), Unit("lib.jar")]
    for held in twins:
        held.take("org/lib/Bad.class", b"\xca\xfe\xba\xbe")
    assert len(Delivery([Program({"one": twins[0], "two": twins[1]}, {})]).unreadable()) == 2


def test_a_nested_class_named_in_the_text_or_by_its_outer_name_is_found():
    held = {"org/lib/FlawedParser$Inner", "x/Outer$Inner$Child", "org/lib/Other"}
    assert reachability.named_in_text("Class FlawedParser$Inner has a flaw; so do $5 and a$b.", held) == [
        "FlawedParser$Inner"]
    assert match_classes(["x.Outer$Inner"], held) == ["x/Outer$Inner$Child"]
    assert match_classes(["FlawedParser$Inner"], held) == ["org/lib/FlawedParser$Inner"]
    # Only the deeper class held: the text's outer name finds it, whether or not it gives the package.
    assert reachability.named_in_text("Class Outer$Inner has a flaw, as does x.Outer$Inner.", held) == [
        "Outer$Inner", "x.Outer$Inner"]
    assert match_classes(["Outer$Inner"], held) == ["x/Outer$Inner$Child"]
    assert reachability.named_in_text("Class y.Outer$Inner and Outer$Other do not.", held) == []


def test_matching_names_grows_with_their_length_not_its_square():
    import tracemalloc

    def peak(nesting):
        name = "org/lib/A" + "$B" * nesting
        tracemalloc.start()
        match_classes([], [name])
        match_classes(["A$B", "org.lib.A$B", "B", "x.y.A"], [name])
        reachability.named_in_text("A$B is flawed.", {name})
        _, top = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return top
    peak(10)
    # Eight times the length: about eight times the memory; the square was sixty-four times.
    assert peak(8192) < 20 * peak(1024)


@pytest.mark.parametrize("listing, entry", [
    ("# one\norg.lib.boot\n", True), ("  org.lib.boot  # the one in use\r\n", True),
    # ServiceLoader fails on a line that is not a class name: it names nothing.
    ("bad line org.lib.boot blah\n", False), ("org.lib.boot;\n", False), ("org.lib.boot org.lib.Other\n", False),
    # A Java name may be of any letters; the file is UTF-8.
    ("org.lib.服务\n", True),
    # A line ends at CR, LF or CR LF, as Java reads one; not at U+2028 or NEL, which a comment may hold.
    ("# c\rorg.lib.boot", True), ("# ignored\u2028org.lib.boot\n", False), ("# ignored\x85org.lib.boot\n", False)])
def test_a_service_file_s_classes_are_read_by_its_syntax_not_by_how_a_class_name_looks(listing, entry):
    provider = "org/lib/服务" if "服务" in listing else "org/lib/boot"
    lib = unit("lib.jar", [make_class(provider)],
               {"META-INF/services/javax.servlet.ServletContainerInitializer": listing})
    war = program(unit("app", [make_class("com/acme/App")]), lib, web=True)
    assert (provider in war.entries) is entry
    if entry:
        assert war.entries[provider].kind == "ServletContainerInitializer"


@pytest.mark.parametrize("listing, entry", [(b"org.lib.boot\n# \xff\n", True), (b"org.lib.bo\xffot\n", False)])
def test_a_byte_of_a_service_file_that_is_not_utf_8_is_replaced_as_service_loader_does(listing, entry):
    # What the byte would be read as in Latin-1 is a class too, so that a reading other than Java's would find it.
    lib = unit("lib.jar", [make_class("org/lib/boot"), make_class("org/lib/bo\ufffdot"), make_class("org/lib/bo\u00ffot")])
    lib.take("META-INF/services/javax.servlet.ServletContainerInitializer", listing)
    war = program(unit("app", [make_class("com/acme/App")]), lib, web=True)
    assert [name for name in war.entries if name.startswith("org/")] == (["org/lib/boot"] if entry else [])


class Dataset:
    """A local copy of the fixes dataset (and NVD's records) with the commits given."""
    directory = Path("none")

    def __init__(self, commits=(), read=None, nvd=None, fixes=None, elsewhere=(), reason=None, vendor=None):
        self.vendor = vendor or {}
        self.commits, self.read, self.nvd, self.elsewhere = list(commits), read or {}, nvd, list(elsewhere)
        self.fixes, self.reason = self.nvd is None if fixes is None else fixes, reason

    def has(self, name):
        return name == "fixes" and self.fixes or name == "nvd" and self.nvd is not None

    def fix_of(self, cve):
        return {"commits": self.commits, "elsewhere": self.elsewhere, "elsewhere_reason": self.reason} \
            if self.commits or self.elsewhere else None

    def fix_commit(self, key):
        return self.read.get(key)

    def vendor_fix(self, cve):
        return self.vendor.get(cve, [])

    def nvd_record(self, cve):
        return {"fix_refs": self.nvd}

    def provenance(self):
        return {}

    def stale(self):
        return []


def test_every_explicit_fix_is_read_together_and_from_the_dataset_when_it_has_read_it():
    key = "org-lib/lib@0123456789abcdef0123456789abcdef01234567"
    typed_key = f"org-lib/lib@{3:040x}"
    tagged = Dataset([{"url": COMMIT, "patch_tag": True}, {"url": commit(1), "patch_tag": False}])
    advisory = {"cves": ["CVE-1"], "references": [commit(2)], "fix_references": [commit(3)]}
    untyped = {**advisory, "fix_references": []}
    assert FixReader(None, tagged)._chosen(advisory) == (
        [key, typed_key], "marked as the patch in the local fixes dataset; typed as the fix by the advisory")
    # Tags known, none of them the patch: the advisory's typed ones, else every commit any of them cites.
    untagged = Dataset([{"url": COMMIT, "patch_tag": False}])
    assert FixReader(None, untagged)._chosen(advisory) == ([typed_key], "typed as the fix by the advisory")
    assert FixReader(None, untagged)._chosen(untyped) == (
        [f"org-lib/lib@{2:040x}", key], "cited, none marked as the fix")
    # Without the fixes dataset, NVD's own record's tags beside the advisory's typed fix.
    nvd = Dataset(nvd=[[COMMIT, True], [commit(4), False]])
    assert FixReader(None, nvd)._chosen(advisory) == (
        [key, typed_key], "tagged as the patch by NVD; typed as the fix by the advisory")
    # The dataset holds the record yet marks none: NVD's record is read, and may tag what the dataset left out.
    both = Dataset([{"url": commit(5), "patch_tag": False}], nvd=[[COMMIT, True]], fixes=True)
    assert FixReader(None, both)._chosen(advisory) == (
        [key, typed_key], "tagged as the patch by NVD; typed as the fix by the advisory")
    # Where the dataset marks one, NVD tags another, and the advisory types a third, every one of them is taken.
    marked = Dataset([{"url": commit(5), "patch_tag": True}], nvd=[[COMMIT, True], [commit(5), True]], fixes=True)
    assert FixReader(None, marked)._chosen(advisory) == (
        [f"org-lib/lib@{5:040x}", key, typed_key],
        "marked as the patch in the local fixes dataset; tagged as the patch by NVD; typed as the fix by the advisory")
    # Save a commit the dataset sets apart as another project's: NVD's tag does not bring it back, and the tag
    # left out is named.
    other = "https://github.com/vendor/product/commit/" + f"{6:040x}"
    apart = Dataset([{"url": commit(5), "patch_tag": True}], nvd=[[other, True]], fixes=True, elsewhere=[other],
                    reason=fixes.OTHER_REPOSITORY)
    assert FixReader(None, apart)._chosen(advisory) == (
        [f"org-lib/lib@{5:040x}", typed_key],
        "marked as the patch in the local fixes dataset; typed as the fix by the advisory; left out as another "
        f"repository's though marked as the patch: vendor/product@{6:040x}")
    # A pull request NVD tags as the patch is read beside a commit the advisory types, commits first.
    pull = Dataset(nvd=[["https://github.com/org-lib/lib/pull/9", True], [commit(4), False]])
    assert FixReader(None, pull)._chosen(advisory) == (
        [typed_key, "org-lib/lib#9"], "tagged as the patch by NVD; typed as the fix by the advisory")
    # A pull request the advisory types as the fix comes before a commit it only cites.
    typed_pull = {**advisory, "fix_references": ["https://github.com/org-lib/lib/pull/7"]}
    assert FixReader(None, untagged)._chosen(typed_pull) == (["org-lib/lib#7"], "typed as the fix by the advisory")
    # An advisory database's own commit is no fix, whichever dataset cites it.
    database = "https://github.com/github/advisory-database/commit/" + "ab" * 20
    own = Dataset([{"url": database, "patch_tag": True}], nvd=[[database, True]], fixes=True)
    assert FixReader(None, own)._chosen(advisory)[1] == "typed as the fix by the advisory"
    # A commit the dataset has read is not fetched; one it read in a form it should not have been is.
    read = Dataset([{"url": COMMIT, "patch_tag": True}],
                   read={key: {"main": [["modified", "src/main/java", "org.lib.FlawedParser"]], "reader": fixes.READER}})
    fix = FixReader(types.SimpleNamespace(offline=False), read).fix(untyped)
    assert fix.classes == ["org.lib.FlawedParser"] and fix.read == [COMMIT]
    assert fix.source == ("fix commits (marked as the patch in the local fixes dataset; read from the local fixes "
                          "dataset)")
    asked = []
    net = types.SimpleNamespace(offline=False, get_digest=lambda url, *a, **k: asked.append(url) or {"main": []})
    FixReader(net, Dataset([{"url": COMMIT, "patch_tag": True}], read={key: {"main": [None], "reader": fixes.READER}})).fix(
        untyped)
    assert asked == [COMMIT + ".diff"]
    # Reader 3 already understood quoted paths and kept the source directory for each class.
    for reader, fetched in ((2, True), (None, True), (3, False), (fixes.READER, False)):
        asked.clear()
        digest = {"main": [["added", "java", "org.lib.FlawedParser"]]} | ({"reader": reader} if reader else {})
        FixReader(net, Dataset([{"url": COMMIT, "patch_tag": True}], read={key: digest})).fix(untyped)
        assert asked == ([COMMIT + ".diff"] if fetched else [])
    assert fixes.stale({"main": [], "reader": 2}) and fixes.stale({"main": []})
    assert not fixes.stale({"unread": "too large", "reader": fixes.READER - 1})
    assert not fixes.stale({"main": [], "reader": fixes.READER})
    assert fixes.stale(None) and fixes.stale({"main": [], "reader": str(fixes.READER)})


def test_a_commit_only_an_earlier_version_s_dataset_read_is_said_to_need_a_sync(tmp_path):
    key = "org-lib/lib@0123456789abcdef0123456789abcdef01234567"
    old = {"main": [["modified", "java", "org.lib.FlawedParser"]], "reader": 2}
    offline = Net(cache_dir=tmp_path, offline=True, transport=None)
    cited = [{"url": COMMIT, "patch_tag": True}, {"url": commit(1), "patch_tag": True}]
    reader = FixReader(offline, Dataset(cited, read={key: old}))
    assert {r["url"]: r["reason"] for r in reader.fix({"cves": ["CVE-1"]}).not_read} == {
        COMMIT: "not in the offline cache; the local fixes dataset holds it in a form this version no longer uses: "
                "run `binwitness db sync fixes`",
        commit(1): "not in the offline cache"}
    reader.fix({"cves": ["CVE-1"]})
    assert reader.outdated == {key}    # counted once, however many findings cite it
    # A record that is damaged is one to read again too, as `db status` counts it.
    damaged = FixReader(offline, Dataset(cited, read={key: {}}))
    damaged.fix({"cves": ["CVE-1"]})
    assert damaged.outdated == {key}
    # Fetched again, it is not missed.
    online = FixReader(types.SimpleNamespace(offline=False, get_digest=lambda url, *a, **k: {"main": []}),
                       Dataset(cited, read={key: old}))
    assert online.fix({"cves": ["CVE-1"]}).not_read == [] and online.outdated == set()


def test_fix_selection_combines_explicit_sources_and_keeps_pull_requests_beside_commits():
    a, b, c = commit(1), commit(2), commit(3)
    ka, kb, kc = (f"org-lib/lib@{n:040x}" for n in (1, 2, 3))
    pull = "https://github.com/org-lib/lib/pull/12"
    # NVD tags B; the advisory types A and B: both are read and both sources are named.
    nvd = Dataset(nvd=[[b, True]])
    assert FixReader(None, nvd)._chosen({"cves": ["CVE-1"], "references": [], "fix_references": [a, b]}) == (
        [kb, ka], "tagged as the patch by NVD; typed as the fix by the advisory")
    # NVD tags B; the advisory types only A: both are read.
    assert FixReader(None, nvd)._chosen({"cves": ["CVE-1"], "references": [], "fix_references": [a]}) == (
        [kb, ka], "tagged as the patch by NVD; typed as the fix by the advisory")
    # The advisory types a pull request and a commit: both are read (commits first) and Fix.source names both kinds.
    advisory = {"cves": ["CVE-1"], "references": [], "fix_references": [pull, b]}
    assert FixReader(None)._chosen(advisory) == ([kb, "org-lib/lib#12"], "typed as the fix by the advisory")
    net = types.SimpleNamespace(
        offline=False,
        get_digest=lambda url, *a, **k: {"main": [["modified", "src/main/java", "org.lib.FlawedParser"]]})
    fix = FixReader(net).fix(advisory)
    assert fix.read == [b, pull]
    assert fix.source == "fix commits and pull requests (typed as the fix by the advisory)"
    # Control: only the dataset marks C, nothing is typed.
    only_dataset = Dataset([{"url": c, "patch_tag": True}])
    assert FixReader(None, only_dataset)._chosen({"cves": ["CVE-1"], "references": [a], "fix_references": []}) == (
        [kc], "marked as the patch in the local fixes dataset")


def test_a_commit_nvd_tags_beside_the_one_the_dataset_marks_is_a_target_too():
    # The dataset marks a commit that changes a class the application does not reach; NVD tags another, of the same
    # project, that changes the one it does. With the second left out, "no path found" would rest on half the fix.
    unused = f"org-lib/lib@{5:040x}"
    key = "org-lib/lib@0123456789abcdef0123456789abcdef01234567"
    read = {unused: {"main": [["modified", "src/main/java", "org.lib.UnusedCodec"]], "reader": fixes.READER},
            key: {"main": [["modified", "src/main/java", "org.lib.FlawedParser"]], "reader": fixes.READER}}
    advisory = {"cves": ["CVE-1"], "references": [], "fix_references": []}
    for nvd, finding in (([[commit(5), True]], "no_path_found"), ([[commit(5), True], [COMMIT, True]], "potential_path")):
        dataset = Dataset([{"url": commit(5), "patch_tag": True}, {"url": COMMIT, "patch_tag": False}], read=read,
                          nvd=nvd, fixes=True)
        found, _ = annotated(library_graph(), advisory, reader=FixReader(types.SimpleNamespace(offline=True), dataset))
        assert found["finding"] == finding
    assert found["targets"] == ["org.lib.FlawedParser", "org.lib.UnusedCodec"] and found["fix"]["read"] == [
        commit(5), COMMIT]


ONE_FILE = b"diff --git a/src/main/java/org/x/A.java b/src/main/java/org/x/A.java\n"


@pytest.mark.parametrize("body", [b"", b" " * 2048 + b"<html>", b"From proxy", b"<!DOCTYPE html>", b"diff --git error",
                                  b"diff --git \nerror", b"  " + ONE_FILE, b"\n" + ONE_FILE])
def test_an_answer_that_is_not_a_diff_is_refused(body):
    with pytest.raises(ValueError, match="not a diff"):
        reachability._diff_classes(body)


@pytest.mark.parametrize("header, change, name", [
    (b'diff --git "a/src/main/java/org/x/Caf\\303\\251.java" "b/src/main/java/org/x/Caf\\303\\251.java"\n'
     b"new file mode 100644\n", "added", "org.x.Caf\u00e9"),
    (b'diff --git "a/src/main/java/org/x/Caf\\303\\251.java" b/src/main/java/org/x/B.java\nsimilarity index 90%\n'
     b'rename from "src/main/java/org/x/Caf\\303\\251.java"\n', "renamed", "org.x.Caf\u00e9"),
    (b'diff --git a/src/main/java/org/x/B.java "b/src/main/java/org/x/Caf\\303\\251.java"\nsimilarity index 90%\n'
     b"rename from src/main/java/org/x/B.java\n", "renamed", "org.x.B"),
    (b'diff --git a/src/main/java/org/x/B.java "b/src/main/java/org/x/Caf\\303\\251.java"\nindex 1..2 100644\n',
     "modified", "org.x.B"),
    (b'diff --git "a/src/main/java/org/x/Tab\\tbed.java" "b/src/main/java/org/x/Tab\\tbed.java"\n'
     b"deleted file mode 100644\n", "deleted", "org.x.Tab\tbed")])
def test_a_path_git_quoted_is_read_as_git_wrote_it(header, change, name):
    found = reachability._diff_classes(ONE_FILE + header + b"--- a/x\n+++ b/x\n")["main"]
    assert [[c, n] for c, _, n in found] == sorted([["modified", "org.x.A"], [change, name]])


@pytest.mark.parametrize("header", [
    b'diff --git "a/src/main/java/org/x/Bad\\q.java" "b/src/main/java/org/x/Bad\\q.java"\n',
    b'diff --git "a/src/main/java/org/x/Open.java\n', b"diff --git src/main/java/org/x/A.java b/x\n",
    b"diff --git a/src/main/java/org/x/A.java b/src/main/java/org/x/B.java\nsimilarity index 90%\n"
    b'rename from "src/main/java/org/x/A.java" and more\n',
    # The second path is read as well, though only the first is taken.
    b'diff --git a/src/main/java/org/x/A.java "b/src/x\\q.java"\n',
    b'diff --git a/src/main/java/org/x/A.java "b/src/main/java/org/x/A.java" more\n',
    b'diff --git "a/src/main/java/org/x/A.java" "c/src/main/java/org/x/A.java"\n',
    b'diff --git "a/src/main/java/org/x/A.java" b/src/main/java/org/x/A".java\n',
    b"diff --git a/src/main/java/org/x/A.java\n"])
def test_a_diff_with_a_path_not_written_as_git_writes_one_is_a_commit_not_read_rather_than_read_wrong(header):
    assert reachability._diff_classes(ONE_FILE + header + b"new file mode 100644\n") == {"unread": fixes.UNPARSED_PATH}


@pytest.mark.parametrize("digest", [[], {"main": [None]}, {"main": "x"}, {"unread": 7}, None])
def test_a_digest_not_of_its_form_is_a_commit_not_read(digest):
    net = types.SimpleNamespace(offline=False, get_digest=lambda *a, **k: digest)
    fix = FixReader(net).fix({"references": [COMMIT]})
    assert fix.read == [] and fix.not_read[0]["url"] == COMMIT


# ---- a scan -----------------------------------------------------------------------------------------------------


SHA = "0123456789abcdef0123456789abcdef01234567"
FIX_COMMIT = f"https://github.com/example/lib/commit/{SHA}"
FIX_DIFF = (b"diff --git a/src/main/java/org/example/FlawedReader.java b/src/main/java/org/example/FlawedReader.java\n"
            b"--- a/src/main/java/org/example/FlawedReader.java\n+++ b/src/main/java/org/example/FlawedReader.java\n")
LIBRARY_CLASSES = {
    "org/example/Parser.class": make_class("org/example/Parser", calls=(("org/example/FlawedReader", "read"),)),
    "org/example/FlawedReader.class": make_class("org/example/FlawedReader"),
    "org/example/Other.class": make_class("org/example/Other")}
LIBRARY = make_jar("org.example", "lib", "1.0", LIBRARY_CLASSES)
PATH_TEXT = ("Orders → Parser → FlawedReader [2 steps]; the component is as identified; not judged: whether input "
             "reaches it, privileges, configuration, environment")
CONTROLLER = make_class("com/acme/web/Orders", calls=(("org/example/Parser", "parse"),),
                        annotations=("Lorg/springframework/web/bind/annotation/RestController;",))


@pytest.fixture
def application(tmp_path):
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/lib/lib-1.0.jar": LIBRARY,
                    "WEB-INF/web.xml": "<web-app/>"})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": war}))
    return path


def application_routes(library=LIBRARY, **changed):
    from test_scan import RECORDS, routes, sha1_b64
    record = {**RECORDS["GHSA-aaaa"], "references": [{"type": "FIX", "url": FIX_COMMIT}],
              "details": "The parser does not check its input.", **changed}
    digest = sha1_b64(library).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
    return {f"hash.value={digest}": {"results": [{"version": {"versionKey": {
                "system": "MAVEN", "name": "org.example:lib", "version": "1.0"}, "licenses": ["Apache-2.0"]}}]},
            **routes(**{"/v1/vulns/": lambda m, url, b: record}), f"/commit/{SHA}.diff": FIX_DIFF}


def scanned(tmp_path, application, transport, offline=False, db=None, **options):
    from binwitness.scan import Options, scan
    net = Net(cache_dir=tmp_path / "cache", transport=transport, sleep=lambda s: None, offline=offline)
    return scan([application], net, Options(scan_js=False, **options), log=lambda m: None, db=db)


def test_a_scan_reads_an_advisory_s_typed_fix_beside_a_marked_patch_commit(tmp_path, application):
    other_sha = "f" * 40
    other_commit = f"https://github.com/example/lib/commit/{other_sha}"
    other_diff = (b"diff --git a/src/main/java/org/example/Other.java b/src/main/java/org/example/Other.java\n"
                  b"--- a/src/main/java/org/example/Other.java\n+++ b/src/main/java/org/example/Other.java\n")
    routes = {**application_routes(), f"/commit/{other_sha}.diff": other_diff}
    dataset = Dataset([{"url": other_commit, "patch_tag": True}])
    result = scanned(tmp_path, application, ScriptedTransport(routes), db=dataset)
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert [s["class"] for s in found["chain"]] == ["com.acme.web.Orders", "org.example.Parser",
                                                    "org.example.FlawedReader"]
    assert found["fix"] == {"read": [other_commit, FIX_COMMIT]}
    assert found["targets_from"] == [
        "fix commits (marked as the patch in the local fixes dataset; typed as the fix by the advisory)"]


def test_a_scan_annotates_a_finding_with_the_path_from_the_application_to_the_fixed_class(tmp_path, application):
    transport = ScriptedTransport(application_routes())
    result = scanned(tmp_path, application, transport)
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert [s["class"] for s in found["chain"]] == ["com.acme.web.Orders", "org.example.Parser",
                                                    "org.example.FlawedReader"]
    assert found["entry"]["kind"] == "Spring request mapping"
    assert found["chain"][0]["in"] == "shop.zip!/shop.war!/WEB-INF/classes/com/acme/web/Orders.class"
    assert found["chain"][1]["in"] == "lib-1.0.jar"
    assert (found["targets_from"], found["fix"]) == (["fix commits (typed as the fix by the advisory)"],
                                                     {"read": [FIX_COMMIT]})
    assert [url for _, url, _ in transport.calls if "github.com" in url] == [FIX_COMMIT + ".diff"]
    account = result["reachability"]
    assert account["analysed"] and account["entry_classes"] == 1 and account["classes"] == 4
    assert account["applications"] == [{"application": "shop.zip!/shop.war", "classes": 4, "entry_classes": 1,
                                         "classes_reached": 3, "application_units": ["shop.zip!/shop.war"]}]
    assert account["unreadable_classes"] == 0
    assert result["summary"]["reachability"]["paths_by_evidence"] == {"bytecode": 1}

    # Replayed offline, from the cache alone: the same annotation, and no request.
    silent = ScriptedTransport()
    replayed = scanned(tmp_path, application, silent, offline=True)
    assert silent.calls == [] and replayed["options"]["offline"]
    assert replayed["vulnerabilities"]["CVE-2023-0001"]["affects"] == result["vulnerabilities"]["CVE-2023-0001"][
        "affects"]


def test_a_scan_that_an_outdated_fixes_dataset_leaves_short_says_so_and_what_to_run(tmp_path, application):
    from binwitness.output import render_summary
    # Fills the cache with everything but the diff.
    scanned(tmp_path, application, ScriptedTransport({**application_routes(), f"/commit/{SHA}.diff": (503, b"")}))
    key = f"example/lib@{SHA}"
    old = {"main": [["modified", "java", "org.example.FlawedReader"]], "reader": 2}
    missed = scanned(tmp_path, application, ScriptedTransport(), offline=True, db=Dataset(read={key: old}))
    warning = ("1 fix commit was not read though the local fixes dataset holds it, in a form this version no longer "
               "uses, so reachability has fewer classes to look for; run `binwitness db sync fixes`")
    assert warning in missed["warnings"]
    assert "tip          " + warning in render_summary(missed)
    current = scanned(tmp_path, application, ScriptedTransport(), offline=True,
                      db=Dataset(read={key: {**old, "reader": fixes.READER}}))
    assert current["summary"]["reachability"]["potential_path"] == 1
    assert not any("db sync fixes" in w for w in current["warnings"])
    assert "db sync fixes" not in render_summary(current)


def test_an_outdated_fix_no_application_is_searched_for_is_not_said_to_be_missed(tmp_path):
    # tools.war holds the library but no code of an application, so reading the fix again would change nothing.
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({
        "shop.war": make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/web.xml": "<web-app/>"}),
        "tools.war": make_zip({"WEB-INF/lib/lib-1.0.jar": LIBRARY, "WEB-INF/web.xml": "<web-app/>"})}))
    scanned(tmp_path, path, ScriptedTransport({**application_routes(), f"/commit/{SHA}.diff": (503, b"")}))
    old = {"main": [["modified", "java", "org.example.FlawedReader"]], "reader": 2}
    result = scanned(tmp_path, path, ScriptedTransport(), offline=True, db=Dataset(read={f"example/lib@{SHA}": old}))
    affects = result["vulnerabilities"]["CVE-2023-0001"]["affects"]
    assert [a["reachability"]["reason_code"] for a in affects.values()] == ["no_target"]
    assert not any("db sync fixes" in w for w in result["warnings"])


def test_the_annotation_changes_no_finding_and_no_count(tmp_path, application):
    on = scanned(tmp_path, application, ScriptedTransport(application_routes()))
    transport = ScriptedTransport(application_routes())
    off = scanned(tmp_path / "off", application, transport, reachability=False)
    assert not any("github.com" in url for _, url, _ in transport.calls)
    assert sorted(on["vulnerabilities"]) == sorted(off["vulnerabilities"])
    assert {k: v for k, v in on["summary"].items() if k not in ("reachability", "requests")} == {
        k: v for k, v in off["summary"].items() if k not in ("reachability", "requests")}
    found = off["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["reason_code"] == "turned_off"
    assert off["reachability"]["not_analysed"] == "turned off for this scan (--no-reachability)"
    assert off["options"]["reachability"] is False


def test_every_output_carries_the_annotation_and_none_reads_as_a_verdict(tmp_path, application):
    from binwitness.output import cyclonedx, render_summary, write_all
    result = scanned(tmp_path, application, ScriptedTransport(application_routes()))
    summary = render_summary(result)
    assert "reachable    of 1 finding-component pairs: potential path 1 (bytecode 1), no path found 0, " \
           "not analysed 0 (0%)" in summary
    assert "no path found is not proof of safety" in summary
    assert "[path: bytecode]" in summary
    properties = {p["name"]: p["value"] for v in cyclonedx(result)["vulnerabilities"] for p in v.get("properties", [])}
    assert properties["binwitness:reachability"] == ("pkg:maven/org.example/lib@1.0: potential path (bytecode): "
                                                     + PATH_TEXT)
    paths = write_all(result, tmp_path / "out")
    table = (tmp_path / "out" / "vulnerabilities.csv").read_text(encoding="utf-8-sig")
    heading, row = table.splitlines()[:2]
    assert heading.endswith("not a verdict on exploitability),only in development dependencies,only in components known by a trace,accepted")
    assert row.endswith(f'"potential path (bytecode): {PATH_TEXT}",,,')
    assert paths


def test_an_mcp_answer_that_no_path_was_found_says_what_the_search_does_not_cover(tmp_path, application):
    from binwitness.output import write_all
    from test_mcp import service
    result = scanned(tmp_path, application, ScriptedTransport(application_routes()))
    for entry in result["vulnerabilities"].values():
        for affected in entry["affects"].values():
            affected["reachability"] = annotated(library_graph(), {"text": "A flaw in UnusedCodec."})[0]
    write_all(result, tmp_path / "out")
    served = service(tmp_path / "mcp")
    scan_id = served.open_result(str(tmp_path / "out"))["scan_id"]
    for answer in (served.get_vulnerability(scan_id, "CVE-2023-0001"), served.get_component(scan_id, "org.example:lib@1.0")):
        assert answer["coverage"]["reachability_not_covered"] == list(reachability.NOT_COVERED)


def test_mcp_answers_carry_the_annotation_with_what_it_rests_on(tmp_path, application):
    from binwitness.output import write_all
    from test_mcp import service
    write_all(scanned(tmp_path, application, ScriptedTransport(application_routes())), tmp_path / "out")
    served = service(tmp_path / "mcp")
    scan_id = served.open_result(str(tmp_path / "out"))["scan_id"]
    finding = served.get_component(scan_id, "org.example:lib@1.0")["component"]["findings"][0]["reachability"]
    assert finding["finding"] == "potential_path" and "chain" not in finding
    assert finding["text"] == "potential path (bytecode): " + PATH_TEXT
    detail = served.get_vulnerability(scan_id, "CVE-2023-0001")
    affected = detail["affects"][0]["reachability"]
    assert len(affected["chain"]) == 3 and "reachability_not_covered" not in detail["coverage"]
    overview = served.overview(scan_id)
    assert overview["reachability"]["potential_path"] == 1
    assert overview["reachability"]["meaning"]["no_path_found"].startswith("no chain was found")
    assert overview["worst_findings"][0]["reachability"] == "potential path (bytecode): " + PATH_TEXT
    coverage = overview["coverage"]["reachability"]
    assert coverage["statement"] == reachability.STATEMENT and coverage["entry_classes"] == 1
    assert coverage["unreadable_classes"] == 0 and coverage["applications"][0]["application"] == "shop.zip!/shop.war"
    assert coverage["not_covered"] == list(reachability.NOT_COVERED)


def test_a_war_s_classes_are_searched_apart_from_another_war_s(tmp_path):
    quiet = make_class("com/acme/admin/Status")
    first = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/lib/lib-1.0.jar": LIBRARY})
    second = make_zip({"WEB-INF/classes/com/acme/admin/Status.class": quiet, "WEB-INF/lib/lib-1.0.jar": LIBRARY})
    path = tmp_path / "two.zip"
    path.write_bytes(make_zip({"shop.war": first, "admin.war": second}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert (found["finding"], found["application"]) == ("potential_path", "two.zip!/shop.war")
    assert found["applications"] == {"with_path": ["two.zip!/shop.war"], "without_path": ["two.zip!/admin.war"]}
    assert sorted(a["application"] for a in result["reachability"]["applications"]) == [
        "two.zip!/admin.war", "two.zip!/shop.war"]


def test_application_classes_that_cannot_be_read_are_counted_and_not_taken_for_no_code(tmp_path, application,
                                                                                         monkeypatch):
    from binwitness import archive
    monkeypatch.setattr(archive, "CLASS_MAX_SIZE", 64)
    result = scanned(tmp_path, application, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["reason_code"] == "application_unreadable"
    account = result["reachability"]
    assert account["unreadable_classes"] == 1 and not account["analysed"]
    assert account["unreadable_examples"] == ["shop.zip!/shop.war!/WEB-INF/classes/com/acme/web/Orders.class"]
    assert account["unreadable_by_reason"] == {"larger than": 1}


def test_a_library_both_in_a_jar_of_its_own_and_shaded_into_another_is_searched_in_both(monkeypatch):
    from binwitness import scan as scanning
    monkeypatch.setattr(scanning, "entries", lambda facts: facts)
    own, host = Unit("lib-1.0.jar"), Unit("all-1.0.jar")
    for held in (own, host):
        held.take("org/example/lib/FlawedReader.class", make_class("org/example/lib/FlawedReader"))
    host.take("org/example/all/Main.class", make_class("org/example/all/Main"))
    jars = {sha1: types.SimpleNamespace(facts={path: (0, 0) for path in held.by_path}, code=held)
            for sha1, held in (("aa", own), ("bb", host))}
    lib = {"purl": "pkg:maven/org.example/lib@1.0", "name": "org.example:lib", "files": [{"sha1": "aa"}],
           "contained_in": ["all-1.0.jar"]}
    everything = {"purl": "pkg:maven/org.example/all@1.0", "name": "org.example:all", "files": [{"sha1": "bb"}],
                  "contained_in": []}
    hosts = {lib["purl"]: {"bb"}}
    listings = scanning._Listings(jars, hosts, [everything, lib], every_shaded=True)
    assert scanning._classes_of(lib, jars, listings) == {"aa": {"org/example/lib/FlawedReader"},
                                                         "bb": {"org/example/lib/FlawedReader"}}
    # Nor is the library's share of the host taken for the host's own code.
    assert listings.shaded_into("bb") == {"org/example/lib/FlawedReader.class"}
    # The listing the NVD checks use leaves a library with a jar of its own to that jar.
    assert scanning._classes_of(lib, jars, scanning._Listings(jars, hosts, [everything, lib])) == {
        "aa": {"org/example/lib/FlawedReader"}}


def comparable(result):
    """A result without what reachability adds, and what was asked for it: with the analysis off it is the same."""
    def plain(finding):
        return {**finding, "affects": {ref: {k: v for k, v in affected.items() if k != "reachability"}
                                       for ref, affected in finding["affects"].items()}}
    return ({k: v for k, v in result["summary"].items() if k not in ("reachability", "requests")}, result["components"],
            {key: plain(v) for key, v in result["vulnerabilities"].items()}, sorted(result["warnings"]))


def test_a_class_nested_past_the_limit_is_unreadable_and_changes_nothing_else(tmp_path):
    deep = make_class("org/example/Deep", annotations=("Lorg/example/Marker;",), nesting=5000)
    library = make_jar("org.example", "lib", "1.0", {**LIBRARY_CLASSES, "org/example/Deep.class": deep})
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/lib/lib-1.0.jar": library,
                    "WEB-INF/classes/com/acme/web/Deep.class": make_class(
                        "com/acme/web/Deep", annotations=("Lorg/example/Marker;",), nesting=5000)})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": war}))
    on = scanned(tmp_path, path, ScriptedTransport(application_routes(library)))
    off = scanned(tmp_path / "off", path, ScriptedTransport(application_routes(library)), reachability=False)
    assert comparable(on) == comparable(off)
    found = on["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path"
    assert on["reachability"]["unreadable_by_reason"] == {"annotations nested too deep": 2}


def test_a_class_that_fails_its_check_is_unreadable_at_every_level_and_no_warning(tmp_path):
    from binwitness.output import write_all
    from test_mcp import service
    damaged = CONTROLLER.replace(b"RestController", b"RestKontroller")
    war = bytearray(make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER,
                              "WEB-INF/lib/lib-1.0.jar": LIBRARY}))
    at = war.index(CONTROLLER)
    war[at:at + len(CONTROLLER)] = damaged    # the CRC stated is the old one's
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": bytes(war)}))
    on = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    off = scanned(tmp_path / "off", path, ScriptedTransport(application_routes()), reachability=False)
    assert comparable(on) == comparable(off)
    found = on["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["reason_code"] == "application_unreadable"
    account = on["reachability"]
    assert account["unreadable_classes"] == 1 and account["unreadable_examples"] == [
        "shop.zip!/shop.war!/WEB-INF/classes/com/acme/web/Orders.class"]
    assert account["not_analysed"] == "the delivery holds application code, but none of its class files could be read"
    write_all(on, tmp_path / "out")
    served = service(tmp_path / "mcp")
    scan_id = served.open_result(str(tmp_path / "out"))["scan_id"]
    coverage = served.overview(scan_id)["coverage"]["reachability"]
    assert (coverage["analysed"], coverage["not_analysed"]) == (False, account["not_analysed"])
    assert coverage["completeness"] == {"complete": False, "gaps": {
        "pairs_not_analysed": 1, "pairs_fix_partly_unread": 0, "pairs_targets_partly_searched": 0,
        "pairs_applications_partly_searched": 0, "unreadable_classes": 1, "unreadable_resources": 0}}


def test_a_war_s_class_outside_its_classes_folder_is_not_another_war_s(tmp_path):
    first = make_zip({"com/acme/web/Orders.class": CONTROLLER, "WEB-INF/web.xml": "<web-app/>"})
    second = make_zip({"WEB-INF/classes/com/acme/admin/Status.class": make_class("com/acme/admin/Status"),
                       "WEB-INF/lib/lib-1.0.jar": LIBRARY})
    path = tmp_path / "two.zip"
    path.write_bytes(make_zip({"a.war": first, "b.war": second}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "no_path_found" and found["searched"]["applications"] == 1


@pytest.mark.parametrize("changed", [
    {"references": 7}, {"references": [None, {"url": None}, "x", {"type": "FIX", "url": FIX_COMMIT}]},
    {"aliases": None}, {"aliases": [None, "CVE-2023-0001"]}, {"summary": 7, "details": 7}, {"details": ["x"]},
    {"severity": "high"}, {"database_specific": []}, {"database_specific": {"severity": 7}}, {"modified": 7},
    {"id": None}, {"id": 7}, {"affected": None}, {"affected": [None]}, {"affected": [{"package": None}]},
    {"affected": [{"ranges": None, "versions": [7]}]}, {"affected": [{"ranges": [None, {"events": [None, 7]}]}]},
    {"affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": 7}]}]}]},
    {"affected": [{"package": {"ecosystem": "Maven", "name": "org.example:lib"}, "versions": [7, "1.0"], "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": 7}, {"fixed": "1.1"}, None]}]}]}])
@pytest.mark.parametrize("reach", [True, False])
def test_a_record_with_fields_of_another_type_costs_those_fields_not_the_scan(tmp_path, application, changed, reach):
    result = scanned(tmp_path, application, ScriptedTransport(application_routes(**changed)), reachability=reach)
    (key, finding), = result["vulnerabilities"].items()
    assert key in ("CVE-2023-0001", "GHSA-aaaa") and isinstance(finding["summary"], str)
    assert all(isinstance(fixed, str) for fixed in finding["affects"]["pkg:maven/org.example/lib@1.0"]["fixed"])
    # A record fetched by its id is that one, whatever its own id field says.
    assert finding["osv_ids"] == ["GHSA-aaaa"] and result["summary"].get("incomplete", {}) == {}
    if reach and changed.get("references") != 7:
        assert finding["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]["finding"] == "potential_path"


def test_an_affected_entry_keeps_of_each_part_only_what_is_of_its_type():
    from binwitness import vulns
    record = {"id": "GHSA-aaaa", "affected": [None, {"package": None, "versions": [7, "1.0"], "ranges": [
        None, {"type": "ECOSYSTEM", "events": [None, {"introduced": "0", "fixed": 7}, {"fixed": "1.1"}]}]}]}
    assert vulns.cleaned(record)["affected"] == [{"package": {}, "versions": ["1.0"], "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]


@pytest.mark.parametrize("garbled, said", [
    (lambda result: {**result, "vulns": [{"modified": v["modified"]} for v in result["vulns"]]}, "without an id"),
    (lambda result: {**result, "vulns": [None]}, "without an id"),
    (lambda result: {**result, "vulns": [v["id"] for v in result["vulns"]]}, "without an id"),
    (lambda result: {**result, "vulns": result["vulns"][0]}, "without an id"),
    # OSV leaves the field out when it lists none: a null is no answer.
    (lambda result: {**result, "vulns": None}, "without an id"),
    (lambda result: None, "is not a record"), (lambda result: result["vulns"][0]["id"], "is not a record")])
@pytest.mark.parametrize("reach", [True, False])
def test_a_vulnerability_listed_without_an_id_leaves_its_package_not_checked(tmp_path, application, garbled, said,
                                                                              reach):
    from binwitness.coverage import UNCHECKED
    from test_scan import querybatch
    def unnamed(method, url, body):
        answer = querybatch(method, url, body)
        answer["results"] = [garbled(result) if result.get("vulns") else result for result in answer["results"]]
        return answer
    routes = {**application_routes(), "querybatch": unnamed}
    result = scanned(tmp_path, application, ScriptedTransport(routes), reachability=reach)
    (item,) = [c for c in result["components"] if c["name"] == "org.example:lib"]
    assert result["vulnerabilities"] == {} and item["vulnerabilities_checked"] is False
    assert result["summary"]["incomplete"]["vulnerabilities_not_checked"] == 1
    assert "vulnerabilities_not_checked" in UNCHECKED    # so --fail-on exits 4, not 0
    assert any(said in w for w in result["warnings"])


def test_a_local_record_without_an_id_leaves_its_package_not_checked():
    from binwitness.scan import _attach_vulnerabilities
    class Local:
        def has(self, name):
            return name == "osv-maven"
        def osv_records(self, ecosystem, name):
            from test_scan import RECORDS
            return [{**RECORDS["GHSA-aaaa"], "id": None}] if self.unnamed else [None]
    for unnamed in (True, False):
        Local.unnamed = unnamed
        items = [{"ecosystem": "maven", "name": "org.example:lib", "version": "1.0",
                  "purl": "pkg:maven/org.example/lib@1.0"}]
        warnings = []
        table, _, _ = _attach_vulnerabilities(None, Local(), items, {}, 1, warnings, lambda m: None)
        assert table == {} and items[0]["vulnerabilities_checked"] is False
        assert warnings == ["OSV: records without an id for 1 package(s), whose vulnerabilities are not all shown"]


@pytest.mark.parametrize("own", ["org/example/FlawedReader", "org/example/Parser"])
@pytest.mark.parametrize("in_war_too", [True, False])
def test_a_jar_both_in_an_ear_s_lib_and_a_war_s_is_not_shadowed_by_the_war_s_classes(tmp_path, own, in_war_too):
    # The war's classes folder holds a class of the library's too (its own Parser calls nothing); the copy in the
    # EAR's lib/ may still be the one loaded (a parent class loader's), though the war holds the same file in its own
    # lib/: that copy adds nothing, and takes nothing away.
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER,
                    f"WEB-INF/classes/{own}.class": make_class(own),
                    **({"WEB-INF/lib/lib-1.0.jar": LIBRARY} if in_war_too else {})})
    path = tmp_path / "shop.ear"
    path.write_bytes(make_zip({"lib/lib-1.0.jar": LIBRARY, "shop.war": war}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert (found["finding"], found["evidence"]) == ("potential_path", "name_rule")
    assert "shadowed_targets" not in found and found["application"] == "shop.ear!/shop.war"


def test_a_digest_not_of_its_form_in_the_fixes_dataset_is_one_not_read():
    key = f"org-lib/lib@{1:040x}"
    for damaged in ({"main": [None]}, {"main": "x"}, {"unread": 7}, [], "x", {"unread": "too large", "main": [None]}):
        found = fixes.fix_of({"commits": [key], "patch": [key]}, {key: damaged})
        state = "too large" if isinstance(damaged, dict) and damaged.get("unread") == "too large" else "not read"
        assert found["commits"] == [{"url": commit(1), "patch_tag": True, "read": state}]
        assert found["classes"] == [] and found["classes_from"] is None


def test_a_pull_request_nvd_tags_as_the_patch_is_kept_with_its_tag():
    from binwitness import nvd as nvd_module
    pull = "https://github.com/org-lib/lib/pull/9"
    record = {"references": [{"url": pull, "tags": ["Patch"]}, {"url": COMMIT, "tags": []},
                             {"url": "https://example.org/notes", "tags": ["Patch"]}]}
    assert nvd_module._fix_refs(record) == [[pull, True], [COMMIT, False]]


@pytest.mark.parametrize("damaged", [False, True])
def test_a_file_naming_classes_that_cannot_be_read_is_a_gap_in_the_analysis_and_no_warning(tmp_path, damaged):
    from binwitness.output import write_all
    from test_mcp import service
    servlet = b"<web-app><servlet><servlet-class>org.example.Parser</servlet-class></servlet></web-app>"
    war = bytearray(make_zip({"WEB-INF/classes/com/acme/web/Quiet.class": make_class("com/acme/web/Quiet"),
                              "WEB-INF/lib/lib-1.0.jar": LIBRARY, "WEB-INF/web.xml": servlet}))
    if damaged:
        at = war.index(servlet)
        war[at:at + len(servlet)] = servlet.replace(b"web-app", b"web-axe")    # the CRC stated is the old one's
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": bytes(war)}))
    on = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    off = scanned(tmp_path / "off", path, ScriptedTransport(application_routes()), reachability=False)
    assert comparable(on) == comparable(off)
    found = on["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == ("no_path_found" if damaged else "potential_path")
    account = on["reachability"]
    assert account["unreadable_resources"] == damaged
    write_all(on, tmp_path / "out")
    served = service(tmp_path / "mcp")
    coverage = served.overview(served.open_result(str(tmp_path / "out"))["scan_id"])["coverage"]["reachability"]
    assert coverage["completeness"]["complete"] is not damaged
    if damaged:
        (example,) = account["unreadable_resource_examples"]
        assert example["file"] == "shop.zip!/shop.war!/WEB-INF/web.xml" and "Bad CRC-32" in example["why"]
        assert coverage["completeness"]["gaps"]["unreadable_resources"] == 1


def test_a_bad_class_does_not_prevent_reading_the_next_one(tmp_path):
    from binwitness.jar import jar_facts
    from binwitness.scan import file_digests
    flawed = LIBRARY_CLASSES["org/example/FlawedReader.class"]
    damaged = bytearray(LIBRARY)
    at = damaged.index(flawed)
    damaged[at:at + len(flawed)] = flawed.replace(b"FlawedReader", b"FlawedRaeder")
    path = tmp_path / "lib-1.0.jar"
    path.write_bytes(bytes(damaged))
    collect = Unit("lib-1.0.jar")
    facts = jar_facts("lib-1.0.jar", path, file_digests(path), collect)
    assert facts.damaged and collect.unreadable == {
        "org/example/FlawedReader.class": "cannot be read (BadZipFile: Bad CRC-32 for file "
                                          "'org/example/FlawedReader.class')"}
    assert "org/example/Other" in collect.classes


def test_a_target_shadowed_everywhere_is_said_so_at_every_level(tmp_path):
    from binwitness.output import write_all
    from test_mcp import service
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/lib/lib-1.0.jar": LIBRARY,
                    "WEB-INF/classes/org/example/FlawedReader.class": make_class("org/example/FlawedReader")})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": war}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert (found["reason_code"], found["shadowed_targets"]) == ("target_shadowed", ["org.example.FlawedReader"])
    assert result["reachability"]["not_analysed"] == "no finding was searched: 1 shadowed by the application's class"
    write_all(result, tmp_path / "out")
    served = service(tmp_path / "mcp")
    coverage = served.overview(served.open_result(str(tmp_path / "out"))["scan_id"])["coverage"]["reachability"]
    assert coverage["not_analysed"] == result["reachability"]["not_analysed"]
    assert coverage["completeness"]["complete"] is False


def test_targets_not_searched_are_counted_apart_and_said_in_the_brief():
    # The fix's class is shadowed by the application's own; the class the advisory names is not.
    app = located("app", {"a.war!/WEB-INF/classes/com/acme/App.class": make_class("com/acme/App"),
                          "a.war!/WEB-INF/classes/org/lib/FlawedParser.class": make_class("org/lib/FlawedParser")})
    lib = located("lib.jar", {"org/lib/FlawedParser.class": make_class("org/lib/FlawedParser"),
                              "org/lib/UnusedCodec.class": make_class("org/lib/UnusedCodec")})
    war = Program({"loose:a": app, "lib": lib}, {"loose:a": None}, scope="a.war", web=True)
    reader = types.SimpleNamespace(prepare=lambda advisories: None, fix=lambda advisory, **_: reachability.Fix(
        classes=["org.lib.FlawedParser"], source="fix commits (typed as the fix by the advisory)", read=[COMMIT]))
    found, summary = annotated(war, {"text": "A flaw in UnusedCodec."},
                               held=("org/lib/FlawedParser", "org/lib/UnusedCodec"),
                               unit_key="lib", reader=reader, log=(logged := []).append)
    assert found["finding"] == "no_path_found"
    assert (found["targets_total"], found["targets_searched"]) == (2, 1)
    assert logged == ["reachability: 0 potential path(s), 1 with no path found (1 of them only partly searched), 0 not analysed, of 1 finding-component pairs"]
    assert found["shadowed_targets"] == ["org.lib.FlawedParser"] and summary["targets_partly_searched"] == 1
    assert "to 1 of 2 target classes (the others not searched: shadowed by the application's classes of the same " \
           "name)" in reachability.brief(found)
    assert reachability.brief(found).endswith(reachability.NOT_JUDGED_BRIEF)


@pytest.mark.parametrize("shadowed", [True, False])
def test_an_application_whose_targets_are_all_shadowed_is_listed_as_not_searched(shadowed):
    lib = located("lib.jar", {"org/lib/FlawedParser.class": make_class("org/lib/FlawedParser")})
    shadowing = located("a", {"a.war!/WEB-INF/classes/com/acme/App.class": make_class("com/acme/App"),
                              "a.war!/WEB-INF/classes/org/lib/FlawedParser.class": make_class("org/lib/FlawedParser")})
    quiet = located("b", {"b.war!/WEB-INF/classes/com/acme/Admin.class": make_class("com/acme/Admin")})
    # Against it, a scope of no code of its own (an EAR's lib/): it runs nothing, and leaves no gap.
    first = Program({"loose:a": shadowing, "lib": lib}, {"loose:a": None}, scope="a.war", web=True) if shadowed \
        else Program({"lib": lib}, {}, scope="a.war", web=True)
    second = Program({"loose:b": quiet, "lib": lib}, {"loose:b": None}, scope="b.war", web=True)
    found, summary = annotated(Delivery([first, second]), {"text": "A flaw in FlawedParser."},
                               held=("org/lib/FlawedParser",), unit_key="lib", log=(logged := []).append)
    assert found["finding"] == "no_path_found" and found["searched"]["applications"] == 1
    assert ("only partly searched" in logged[-1]) is shadowed and "1 with no path found" in logged[-1]
    assert found["applications"] == {"with_path": [], "without_path": ["b.war"], "not_searched": [
        {"application": "a.war", "reason_code": "target_shadowed" if shadowed else "no_application_code"}]}
    # One application searched gives every target a search: the one not searched is counted apart, and said.
    assert found["targets_searched"] == found["targets_total"] == 1
    assert summary["applications_partly_searched"] == int(shadowed)
    assert ("; 1 other application(s) holding it not searched;" in reachability.brief(found)) is shadowed


def test_pairs_searched_in_part_are_said_in_the_summary_line_and_are_gaps_for_an_mcp_client():
    from binwitness.mcp_server import Service
    from binwitness.output import _reach_lines
    found = {"pairs": 3, "potential_path": 0, "no_path_found": 3, "not_analysed": 0, "not_analysed_share": 0.0,
             "not_analysed_by_reason": {}, "paths_by_evidence": {}, "no_path_found_if_created": 0,
             "no_path_found_fix_incomplete": 0, "fix_partly_unread": 0, "targets_partly_searched": 1,
             "applications_partly_searched": 2}
    result = {"options": {"reachability": True}, "summary": {"reachability": found},
              "reachability": {"analysed": True}}
    line = _reach_lines(result)[0]
    assert line.endswith("; 1 with targets not searched (shadowed, or held only where there is no entry point); 2 "
                         "with an application holding the component not searched (its classes unreadable, or the "
                         "targets shadowed)")
    completeness = Service._reach_coverage(result)["completeness"]
    assert completeness["complete"] is False and completeness["gaps"]["pairs_targets_partly_searched"] == 1
    assert completeness["gaps"]["pairs_applications_partly_searched"] == 2


def test_dispatch_runs_the_nearest_declaration_above_the_class_created():
    # Override declares decode again: a Concrete runs Override's, not FlawedParser's, though its constructor runs
    # FlawedParser's.
    app = unit("app", [make_class("com/acme/App", interface_calls=(("org/lib/Codec", "decode"),))])
    lib = unit("lib.jar", [
        make_class("org/lib/Codec", interface=True),
        make_class("org/lib/FlawedParser", interfaces=("org/lib/Codec",), declares=("decode",), abstract=True),
        make_class("org/lib/Override", super_name="org/lib/FlawedParser", declares=("decode",), abstract=True),
        make_class("org/lib/Concrete", super_name="org/lib/Override")])
    found, _ = annotated(program(app, lib), {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",))
    created = found["if_created"]
    assert created["assumes"] == [["org.lib.Concrete"]]
    assert [step["class"] for step in created["chain"]] == ["com.acme.App", "org.lib.Override", "org.lib.FlawedParser"]
    assert "Override.decode" not in created["chain"][1]["how"] and "Concrete" in created["chain"][1]["how"]
    assert created["chain"][2]["evidence"] == "bytecode"


def test_a_path_through_two_dispatches_assumes_a_class_created_for_each():
    app = unit("app", [make_class("com/acme/App", interface_calls=(("org/lib/Codec", "decode"),))])
    lib = unit("lib.jar", [
        make_class("org/lib/Codec", interface=True), make_class("org/lib/Handler", interface=True),
        make_class("org/lib/One", interfaces=("org/lib/Codec",), declares=("decode",),
                   interface_calls=(("org/lib/Handler", "handle"),)),
        make_class("org/lib/FlawedParser", interfaces=("org/lib/Handler",), declares=("handle",))])
    found, _ = annotated(program(app, lib), {"text": "A flaw in FlawedParser."}, held=("org/lib/FlawedParser",))
    assert found["if_created"]["assumes"] == [["org.lib.One"], ["org.lib.FlawedParser"]]
    assert "a path if One and FlawedParser were created outside the analysis" in reachability.brief(found)
    assert reachability._assumed([["a.A", "a.B"], ["a.C"]]) == "one of A, B and C"


@pytest.mark.parametrize("reason", [fixes.NOT_CORROBORATED, None])
def test_a_commit_set_apart_as_not_corroborated_is_taken_once_marked_but_not_on_a_citation_alone(reason):
    # Both commits are of the module's own repository; the dataset (or one written before 1.3.0, which does not say
    # why) set them apart because, when it was built, NVD had not tagged A and no other advisory cited the repository.
    a, b, c = commit(7), commit(8), commit(9)
    advisory = {"cves": ["CVE-1"], "references": [a, b], "fix_references": [b]}
    later = Dataset(nvd=[[a, True], [b, False]], fixes=True, elsewhere=[a, b], reason=reason)
    assert FixReader(None, later)._chosen(advisory) == (
        [f"org-lib/lib@{7:040x}", f"org-lib/lib@{8:040x}"],
        "tagged as the patch by NVD; typed as the fix by the advisory")
    untagged = Dataset(nvd=[[a, False], [b, False]], fixes=True, elsewhere=[a, b], reason=reason)
    assert FixReader(None, untagged)._chosen(advisory) == ([f"org-lib/lib@{8:040x}"], "typed as the fix by the advisory")
    assert FixReader(None, untagged)._chosen({**advisory, "fix_references": [], "references": [a, b, c]}) == (
        [f"org-lib/lib@{9:040x}"], "cited, none marked as the fix")


def test_another_project_s_commit_is_taken_as_the_advisory_s_typed_fix_not_on_nvd_s_tag():
    a, b = commit(7), commit(8)
    advisory = {"cves": ["CVE-1"], "references": [a, b], "fix_references": [a]}
    other = Dataset(nvd=[[a, True]], fixes=True, elsewhere=[a], reason=fixes.OTHER_REPOSITORY)
    # The advisory is of the package itself: its typing the commit as the fix outweighs a guess at whose repository
    # it is. NVD's tag does not, and the tag left out is named.
    assert FixReader(None, other)._chosen(advisory) == ([f"org-lib/lib@{7:040x}"], "typed as the fix by the advisory")
    # Nor does NVD's tag on it, left out, keep the advisory's other fix from being read beside it.
    assert FixReader(None, other)._chosen({**advisory, "fix_references": [b, a]}) == (
        [f"org-lib/lib@{8:040x}", f"org-lib/lib@{7:040x}"], "typed as the fix by the advisory")
    assert FixReader(None, other)._chosen({**advisory, "fix_references": []}) == (
        [f"org-lib/lib@{8:040x}"], "cited, none marked as the fix; left out as another repository's though marked "
                                   f"as the patch: org-lib/lib@{7:040x}")

    class TwoRecords(Dataset):
        """One CVE's record takes as the project's a commit another's sets apart."""

        def fix_of(self, cve):
            if cve == "CVE-1":
                return {"commits": [], "elsewhere": [a], "elsewhere_reason": fixes.OTHER_REPOSITORY}
            return {"commits": [{"url": a, "patch_tag": False}], "elsewhere": [], "elsewhere_reason": None}
    both = TwoRecords(nvd=[[a, True]], fixes=True)
    assert FixReader(None, both)._chosen({**advisory, "cves": ["CVE-1", "CVE-2"], "fix_references": []}) == (
        [f"org-lib/lib@{7:040x}"], "tagged as the patch by NVD")


LIB_PACKAGE = {"ecosystem": "Maven", "name": "org.example:lib"}


def locally_attached(affected):
    from binwitness.scan import _attach_vulnerabilities
    from test_scan import RECORDS

    class Local:
        def has(self, name):
            return name in ("osv-maven", "kev")

        def osv_records(self, ecosystem, name):
            return [RECORDS["GHSA-aaaa"], {**RECORDS["GHSA-aaaa"], "id": "GHSA-odd", "aliases": [], "affected": affected}]

        def kev(self):
            return {"CVE-1999-0001": "2024-01-01"}
    items = [{"ecosystem": "maven", "name": "org.example:lib", "version": "1.0", "purl": "pkg:maven/org.example/lib@1.0"}]
    warnings = []
    table, _, _ = _attach_vulnerabilities(None, Local(), items, {}, 1, warnings, lambda m: None)
    return table, items[0], warnings


@pytest.mark.parametrize("affected", [
    [{"package": LIB_PACKAGE, "versions": "1.0"}], [{"package": LIB_PACKAGE, "versions": [1.0]}],
    [{"package": LIB_PACKAGE}], [{"package": LIB_PACKAGE, "versions": None, "ranges": None}],
    [{"package": LIB_PACKAGE, "versions": [], "ranges": []}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "ECOSYSTEM", "events": None}]}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "ECOSYSTEM", "events": []}]}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "ECOSYSTEM", "events": [{}]}]}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.1"}]}]}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "SEMVER", "events": [{"introduced": 0}, {"fixed": "1.1"}]}]}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "ECOSYSTEM", "events": [None]}]}],
    [{"package": LIB_PACKAGE, "ranges": "x"}], [{"package": LIB_PACKAGE, "ranges": [None]}],
    [{"package": LIB_PACKAGE, "versions": ["2.0"], "ranges": [{"type": 7, "events": []}]}],
    [None], [{"package": "org.example:lib"}], [{"package": {"ecosystem": "Maven", "name": 7}}], "x", None])
def test_a_local_record_whose_affected_versions_cannot_be_read_leaves_its_package_not_checked(affected):
    table, item, warnings = locally_attached(affected)
    # The record read whole stays a finding; the other cannot be read as not affecting 1.0.
    assert list(table) == ["CVE-2023-0001"] and item["vulnerabilities_checked"] is False
    assert warnings == ["OSV: records whose affected versions cannot be read for 1 package(s), whose vulnerabilities "
                        "are not all checked"]


@pytest.mark.parametrize("affected", [
    [{"package": LIB_PACKAGE, "versions": ["2.0"]}],
    [{"package": LIB_PACKAGE, "versions": ["2.0"], "ranges": [{"type": "GIT", "events": None}]}],
    [{"package": LIB_PACKAGE, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}]}]}],
    # Of commits alone: osv.dev finds it by no version either.
    [{"package": LIB_PACKAGE, "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]}],
    [{"package": {"ecosystem": "Maven", "name": "org.other:lib"}, "versions": "1.0"}], [{"ranges": "x"}], []])
def test_a_local_record_read_whole_or_naming_another_package_leaves_the_package_checked(affected):
    table, item, warnings = locally_attached(affected)
    assert list(table) == ["CVE-2023-0001"] and item["vulnerabilities_checked"] is True and warnings == []


def test_a_spring_boot_snapshot_jar_has_entry_points_and_finds_a_path(tmp_path):
    boot_jar = make_jar("com.acme", "petclinic", "1.0-SNAPSHOT", {
        "org/springframework/boot/loader/JarLauncher.class": make_class("org/springframework/boot/loader/JarLauncher"),
        "BOOT-INF/classes/com/acme/web/Orders.class": CONTROLLER,
        "BOOT-INF/lib/lib-1.0.jar": LIBRARY})
    path = tmp_path / "petclinic-1.0-SNAPSHOT.jar"
    path.write_bytes(boot_jar)
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert [step["class"] for step in found["chain"]] == [
        "com.acme.web.Orders", "org.example.Parser", "org.example.FlawedReader"]
    assert result["reachability"]["entry_classes"] == 1


@pytest.mark.parametrize("listed, name, own", [
    ([], "shop-orders-3.1.jar", True), (["0.9", "1.0"], "Shop-Orders.JAR", True), (["0.9", "1.0", "3.1"], "shop-orders-3.1.jar", False),
    (None, "shop-orders-3.1.jar", False),
    # Of what Maven Central has, the index lists the files called .jar alone.
    ([], "shop-orders-3.1.nar", False), (["0.9", "1.0"], "shop-orders-3.1.nar", False)])
def test_a_jar_no_repository_could_be_asked_about_is_the_application_s_when_the_index_lists_no_such_version(
        tmp_path, monkeypatch, listed, name, own):
    """``listed``: the versions the local index has under the jar's coordinates; None: no index is installed."""
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({
        f"lib/{name}": make_jar("com.acme", "shop-orders", "3.1", {"com/acme/web/Orders.class": CONTROLLER}),
        "lib/lib-1.0.jar": LIBRARY}))
    db = LocalDb(tmp_path / "db")
    monkeypatch.setattr(db, "has", lambda name: name == "maven-hashes" and listed is not None)
    monkeypatch.setattr(db, "coordinates_for_sha1", lambda sha1: [])
    monkeypatch.setattr(db, "maven_versions", lambda group, artifact: listed if group == "com.acme" else [])
    result = scanned(tmp_path, path, ScriptedTransport(
        {"/com/acme/shop-orders/3.1/": (503, b"unavailable"), **application_routes()}), db=db)
    orders = next(c for c in result["components"] if c["name"] == "com.acme:shop-orders")
    assert orders["files"][0]["published"] == "unchecked"
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    if own:
        assert found["finding"] == "potential_path" and found["chain"][0]["class"] == "com.acme.web.Orders"
    else:
        assert found["finding"] != "potential_path" and result["reachability"]["entry_classes"] == 0


@pytest.mark.parametrize("published", [True, False])
def test_a_jar_inside_a_published_one_is_not_the_application_s_though_nobody_publishes_it(tmp_path, published):
    host = make_jar("org.example", "host", "2.0", {
        "org/example/host/Host.class": make_class("org/example/host/Host"),
        "home/inner.jar": make_jar("org.example.gems", "inner", "0.1", {"com/acme/web/Orders.class": CONTROLLER})})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"host-2.0.jar": host, "lib-1.0.jar": LIBRARY}))
    result = scanned(tmp_path, path, ScriptedTransport({
        "/org/example/host/2.0/host-2.0.jar.sha1": hashlib.sha1(host).hexdigest().encode() if published else None,
        **application_routes()}))
    assert "org.example.gems:inner" in {component["name"] for component in result["components"]}
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert (found["finding"] == "potential_path") is not published
    assert (result["reachability"]["entry_classes"] == 0) is published


@pytest.mark.parametrize("name", ["web.jar", "web-3.1.jar"])
@pytest.mark.parametrize("listed, own", [([], True), (["2.0"], False), (None, False)])
def test_what_is_merged_into_the_application_s_jar_is_its_own_module_when_the_index_lists_no_version_of_it(
        tmp_path, monkeypatch, listed, own, name):
    """The class is in a folder called web, as a library called web would have it."""
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({name: make_jar("com.acme", "web", "3.1", {
        "META-INF/maven/com.acme/web/pom.properties": "groupId=com.acme\nartifactId=web\nversion=3.1\n",
        "META-INF/maven/com.acme/web-core/pom.properties": "groupId=com.acme\nartifactId=web-core\nversion=3.1\n",
        "META-INF/maven/com.acme.web/orders/pom.properties": "groupId=com.acme.web\nartifactId=orders\nversion=3.1\n",
        "com/acme/web/Start.class": make_class("com/acme/web/Start"),
        "com/acme/web/core/orders/Orders.class": make_class("com/acme/web/core/orders/Orders", new=("org/example/Parser",))}),
        "lib-1.0.jar": LIBRARY}))
    db = LocalDb(tmp_path / "db")
    monkeypatch.setattr(db, "has", lambda name: name == "maven-hashes" and listed is not None)
    monkeypatch.setattr(db, "coordinates_for_sha1", lambda sha1: [])
    monkeypatch.setattr(db, "maven_versions", lambda group, artifact: listed if group.startswith("com.acme") else [])
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()), db=db)
    assert "com.acme.web:orders" in {component["name"] for component in result["components"]}
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert (found["finding"] == "potential_path") is own
    if own:
        assert found["chain"][0]["class"] == "com.acme.web.core.orders.Orders"
        assert result["reachability"]["entry_classes"] == 2


@pytest.mark.parametrize("case", ["identical", "differs", "snapshot", "unidentified"])
def test_a_spring_boot_jar_treats_only_boot_inf_classes_as_entry_points(tmp_path, case):
    loader = make_class("org/springframework/boot/loader/JarLauncher", calls=(("org/example/Other", "run"),))
    entries = {
        "org/springframework/boot/loader/JarLauncher.class": loader,
        "BOOT-INF/classes/com/acme/web/Orders.class": CONTROLLER,
        "BOOT-INF/lib/lib-1.0.jar": LIBRARY}
    if case == "unidentified":
        boot_jar = make_jar(extra=entries)
        filename = "petclinic.jar"
    elif case == "snapshot":
        boot_jar = make_jar("com.acme", "petclinic", "1.0-SNAPSHOT", entries)
        filename = "petclinic-1.0-SNAPSHOT.jar"
    else:
        boot_jar = make_jar("com.acme", "petclinic", "1.0", entries)
        filename = "petclinic-1.0.jar"
    path = tmp_path / filename
    path.write_bytes(boot_jar)
    routes = application_routes()
    if case in ("identical", "differs"):
        digest = hashlib.sha1(boot_jar).hexdigest().encode() if case == "identical" else b"a" * 40
        routes = {"/com/acme/petclinic/1.0/petclinic-1.0.jar.sha1": digest, **routes}
    result = scanned(tmp_path, path, ScriptedTransport(routes))
    if case == "unidentified":
        assert any(u["filename"] == filename for u in result["unidentified"])
    else:
        petclinic = next(c for c in result["components"] if c["name"] == "com.acme:petclinic")
        assert petclinic["files"][0]["published"] == case
    assert result["reachability"]["entry_classes"] == 1
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert [step["class"] for step in found["chain"]] == [
        "com.acme.web.Orders", "org.example.Parser", "org.example.FlawedReader"]
    # Root loader class is not an entry point: a finding whose target only the loader calls has no path.
    other_diff = (b"diff --git a/src/main/java/org/example/Other.java b/src/main/java/org/example/Other.java\n"
                  b"--- a/src/main/java/org/example/Other.java\n+++ b/src/main/java/org/example/Other.java\n")
    other_routes = {**routes, f"/commit/{SHA}.diff": other_diff}
    other_result = scanned(tmp_path / "other", path, ScriptedTransport(other_routes))
    other_found = other_result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"][
        "reachability"]
    assert other_found["finding"] == "no_path_found"


def test_a_snapshot_jar_in_lib_is_application_code_and_not_third_party(tmp_path):
    inner = make_jar(extra={"com/acme/Inner.class": make_class("com/acme/Inner")})
    helper = make_jar("com.acme", "helper", "1.0-SNAPSHOT", {
        "com/acme/Helper.class": make_class("com/acme/Helper", calls=(("org/example/Parser", "parse"),)),
        "nested/inner.jar": inner})
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"lib/helper-1.0-SNAPSHOT.jar": helper, "lib/lib-1.0.jar": LIBRARY}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert [step["class"] for step in found["chain"]] == [
        "com.acme.Helper", "org.example.Parser", "org.example.FlawedReader"]
    # Because a SNAPSHOT jar is not a third-party library, an unidentified jar inside it is still reported.
    assert any(u["filename"] == "inner.jar" for u in result["unidentified"])


@pytest.mark.parametrize("constant", [
    "a-default.xml,b-plugin.xml",
    "classpath:a-default.xml;b-plugin.xml",
    "a-default.xml b-plugin.xml",
    "/a-default.xml\tb-plugin.xml\nc-extra.xml",
    "classpath*:a-default.xml, b-plugin.xml",
])
def test_a_string_constant_listing_several_resources_follows_each_held_one(constant):
    app = unit("app", [make_class("com/acme/App", calls=(("org/lib/Dispatcher", "init"),))])
    lib = unit("lib.jar", [
        make_class("org/lib/Dispatcher", strings=(constant, "Could not load a-default.xml")),
        make_class("org/lib/FlawedParser")],
        resources={"a-default.xml": "<bean class='org.lib.FlawedParser'/>"})
    dispatcher = lib.classes["org/lib/Dispatcher"]
    assert constant in dispatcher.names
    assert "Could not load a-default.xml" not in dispatcher.names
    graph = program(app, lib)
    assert graph.resources_named(constant) == ["a-default.xml"]
    graph.search()
    assert "org/lib/FlawedParser" in graph.best
    chain = graph.chain("org/lib/FlawedParser")
    assert [step["class"] for step in chain] == ["com.acme.App", "org.lib.Dispatcher", "org.lib.FlawedParser"]
    assert chain[2]["evidence"] == "name_rule"
    assert chain[2]["how"] == f'is named in lib.jar!/a-default.xml, which it reads by the name "{constant}"'
    # A delimited constant whose parts are not held resources produces no resource step.
    assert graph.resources_named("missing-a.xml,missing-b.xml") == []


def test_a_scan_follows_a_comma_separated_resource_list_to_the_fixed_class(tmp_path):
    lib = make_jar("org.example", "lib", "1.0", {
        "org/example/Dispatcher.class": make_class("org/example/Dispatcher",
                                                   strings=("a-default.xml,b-plugin.xml",)),
        "org/example/FlawedReader.class": make_class("org/example/FlawedReader"),
        "a-default.xml": "<bean class='org.example.FlawedReader'/>"})
    caller = make_class("com/acme/web/Orders", calls=(("org/example/Dispatcher", "init"),))
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": caller, "WEB-INF/lib/lib-1.0.jar": lib,
                    "WEB-INF/web.xml": "<web-app/>"})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": war}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes(library=lib)))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "name_rule"
    assert [step["class"] for step in found["chain"]] == [
        "com.acme.web.Orders", "org.example.Dispatcher", "org.example.FlawedReader"]
    assert found["chain"][2]["how"] == (
        'is named in lib-1.0.jar!/a-default.xml, which it reads by the name "a-default.xml,b-plugin.xml"')


def test_classfile_recognises_constants_only_classes_and_interfaces():
    assert classfile.read(make_constants_class("org/lib/Constants")).constants_only is True
    assert classfile.read(make_constants_class("org/lib/Constants", clinit=True)).constants_only is True
    assert classfile.read(make_constants_class("org/lib/ConstantApi", interface=True)).constants_only is True
    # A class or interface with a regular method is not constants-only.
    assert classfile.read(make_constants_class("org/lib/WithMethod",
                                               methods=((0x0001, "work", "()V"),))).constants_only is False
    assert classfile.read(make_constants_class("org/lib/ApiWithMethod", interface=True,
                                               methods=((0x0401, "work", "()V"),))).constants_only is False
    # A static field without ConstantValue, a non-final static field, or an instance field disqualifies it.
    assert classfile.read(make_constants_class("org/lib/RuntimeInit",
                                               extra_fields=((0x0019, "OBJ", "Ljava/lang/Object;", False),))
                          ).constants_only is False
    assert classfile.read(make_constants_class("org/lib/Mutable",
                                               extra_fields=((0x0009, "FLAG", "Ljava/lang/String;", True),))
                          ).constants_only is False
    assert classfile.read(make_constants_class("org/lib/InstanceField",
                                               extra_fields=((0x0001, "x", "I", False),))).constants_only is False
    # Empty class, marker interface, exception subclass with serialVersionUID, and annotated Spring config are not.
    assert classfile.read(make_constants_class("org/lib/Empty", constants=())).constants_only is False
    assert classfile.read(make_constants_class("org/lib/Marker", constants=(), interface=True)).constants_only is False
    assert classfile.read(make_constants_class("org/lib/MyException",
                                               super_name="java/lang/RuntimeException")).constants_only is False
    assert classfile.read(make_constants_class("org/lib/AutoConfig",
                                               annotations=("Lorg/springframework/context/annotation/Configuration;",))
                          ).constants_only is False


def test_a_constants_class_whose_initializer_calls_another_class_is_not_constants_only():
    # Its initializer runs when the class is first used, so a use of the class is not compiled away.
    info = classfile.read(make_constants_class("org/lib/Settings", clinit_calls=("org/lib/Registry", "load")))
    assert info.constants_only is False


def test_a_class_is_constants_only_when_every_copy_of_it_is():
    # A multi-release jar's copies of a class are merged: one with code of its own keeps the class a target.
    plain = classfile.read(make_constants_class("org/lib/Constants"))
    working = classfile.read(make_constants_class("org/lib/Constants", methods=((0x0001, "work", "()V"),)))
    assert reachability._merged(plain, plain).constants_only is True
    assert reachability._merged(plain, working).constants_only is False
    assert reachability._merged(working, plain).constants_only is False


def test_a_fix_touching_only_a_constants_only_class_is_not_analysed_at_every_exit(tmp_path):
    from binwitness.output import cyclonedx, render_summary, write_all
    from test_mcp import service
    lib = make_jar("org.example", "lib", "1.0", {
        "org/example/Parser.class": make_class("org/example/Parser"),
        "org/example/Constants.class": make_constants_class("org/example/Constants")})
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/lib/lib-1.0.jar": lib,
                    "WEB-INF/web.xml": "<web-app/>"})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": war}))
    diff = (b"diff --git a/src/main/java/org/example/Constants.java b/src/main/java/org/example/Constants.java\n"
            b"--- a/src/main/java/org/example/Constants.java\n+++ b/src/main/java/org/example/Constants.java\n")
    routes = {**application_routes(library=lib), f"/commit/{SHA}.diff": diff}
    result = scanned(tmp_path, path, ScriptedTransport(routes))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "not_analysed"
    assert found["reason_code"] == "constants_only"
    assert found["constants_only_targets"] == ["org.example.Constants"]
    assert "constant" in found["reason"] and "compiler" in found["reason"]
    assert result["summary"]["reachability"]["not_analysed_by_reason"] == {"constants_only": 1}
    assert result["reachability"]["not_analysed"] == "no finding was searched: 1 constants-only class"
    # Console summary, CycloneDX SBOM, CSV, and MCP all carry the new reason.
    assert "constants-only class 1" in render_summary(result)
    properties = {p["name"]: p["value"] for v in cyclonedx(result)["vulnerabilities"] for p in v.get("properties", [])}
    assert "compile-time constants" in properties["binwitness:reachability"]
    write_all(result, tmp_path / "out")
    assert "compile-time constants" in (tmp_path / "out" / "vulnerabilities.csv").read_text()
    served = service(tmp_path / "mcp")
    scan_id = served.open_result(str(tmp_path / "out"))["scan_id"]
    overview = served.overview(scan_id)
    assert overview["reachability"]["not_analysed_by_reason"] == {"constants_only": 1}
    assert overview["coverage"]["reachability"]["not_analysed"] == result["reachability"]["not_analysed"]
    brief = served.get_component(scan_id, "pkg:maven/org.example/lib@1.0")["component"]["findings"][0]["reachability"]
    assert brief["reason_code"] == "constants_only"
    assert brief["constants_only_targets"] == ["org.example.Constants"]
    detail = served.get_vulnerability(scan_id, "CVE-2023-0001")["affects"][0]["reachability"]
    assert detail["reason_code"] == "constants_only"
    assert detail["constants_only_targets"] == ["org.example.Constants"]


def test_a_fix_touching_a_constants_only_and_a_normal_class_searches_only_the_normal_class(tmp_path):
    lib = make_jar("org.example", "lib", "1.0", {
        **LIBRARY_CLASSES,
        "org/example/Constants.class": make_constants_class("org/example/Constants")})
    war = make_zip({"WEB-INF/classes/com/acme/web/Orders.class": CONTROLLER, "WEB-INF/lib/lib-1.0.jar": lib,
                    "WEB-INF/web.xml": "<web-app/>"})
    path = tmp_path / "shop.zip"
    path.write_bytes(make_zip({"shop.war": war}))
    diff = (b"diff --git a/src/main/java/org/example/Constants.java b/src/main/java/org/example/Constants.java\n"
            b"--- a/src/main/java/org/example/Constants.java\n+++ b/src/main/java/org/example/Constants.java\n"
            b"diff --git a/src/main/java/org/example/FlawedReader.java b/src/main/java/org/example/FlawedReader.java\n"
            b"--- a/src/main/java/org/example/FlawedReader.java\n+++ b/src/main/java/org/example/FlawedReader.java\n")
    routes = {**application_routes(library=lib), f"/commit/{SHA}.diff": diff}
    result = scanned(tmp_path, path, ScriptedTransport(routes))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "potential_path" and found["evidence"] == "bytecode"
    assert found["targets"] == ["org.example.FlawedReader"]
    assert (found["targets_total"], found["targets_searched"]) == (1, 1)
    assert found["constants_only_targets"] == ["org.example.Constants"]


@pytest.mark.parametrize("other", [None, b"damaged", make_jar(extra={"org/example/log/core/Other.class":
                                                                     make_class("org/example/log/core/Other")})])
def test_shaded_subpackages_are_not_entry_points_in_same_named_hosts(tmp_path, other):
    lookup = "org/example/log/core/lookup/Lookup"
    host = make_jar("org.example", "log-core", "1", {
        "META-INF/maven/org.example/second/pom.properties": "groupId=org.example\nartifactId=second\nversion=1",
        "app/Main.class": make_class("app/Main"), lookup + ".class": make_class(lookup, new=("org/example/Parser",))})
    path = tmp_path / "delivery.zip"
    packed = {"a/app.jar": host, "lib-1.0.jar": LIBRARY}
    if other:
        packed["b/app.jar"] = other
    path.write_bytes(make_zip(packed))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()), first_party_jars=("app.",))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["finding"] == "no_path_found"
    assert result["reachability"]["entry_classes"] == (2 if other and other != b"damaged" else 1)


@pytest.mark.parametrize("name", ["META-INF/MANIFEST.MF", "LICENSE", "META-INF/maven/g/a/pom.properties",
                                  "opaque.bin", "META-INF/services/org.Api"])
def test_bad_metadata_does_not_hide_readable_classes(name):
    from binwitness.jar import jar_facts
    held = Unit("app.jar")
    data = make_zip({name: "broken-content", "app/Main.class": make_class("app/Main")})
    facts = jar_facts("app.jar", data.replace(b"broken-content", b"spoilt-content"), collect=held)
    assert len(facts.damaged) == 1 and facts.listing is None
    assert set(held.classes) == {"app/Main"} and not held.unreadable
    assert list(held.unreadable_resources) == ([] if name in ("LICENSE", "opaque.bin") else [name])


def test_a_broken_application_jar_is_a_gap_in_coverage(tmp_path):
    path = tmp_path / "delivery.zip"
    path.write_bytes(make_zip({"app.jar": b"broken", "lib-1.0.jar": LIBRARY}))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()), first_party_jars=("app.",))
    found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
    assert found["reason_code"] == "application_unreadable"
    assert result["reachability"]["unreadable_classes"] == 1
    assert result["reachability"]["unreadable_examples"] == ["app.jar"]


@pytest.mark.parametrize("resource", [None, "BOOT-INF/classes/context.xml", "META-INF/MANIFEST.MF"])
def test_boot_scope_and_resource_entries_without_application_classes(tmp_path, resource):
    loader = "org/springframework/boot/loader/JarLauncher"
    manifest = "META-INF/MANIFEST.MF"
    contents = {loader + ".class": make_class(loader, main=True), "BOOT-INF/classpath.idx": "index",
                manifest: "Main-Class: org.springframework.boot.loader.JarLauncher\n",
                "BOOT-INF/lib/lib-1.0.jar": LIBRARY}
    if resource == manifest:
        contents[manifest] += "Start-Class: org.example.Parser\n"
    elif resource:
        contents[resource] = "org.example.Parser"
    path = tmp_path / "app.jar"
    path.write_bytes(make_jar(extra=contents))
    result = scanned(tmp_path, path, ScriptedTransport(application_routes()))
    account = result["reachability"]
    assert [app["application"] for app in account["applications"]] == ["app.jar"]
    assert account["entry_classes"] == int(bool(resource))
    if resource:
        found = result["vulnerabilities"]["CVE-2023-0001"]["affects"]["pkg:maven/org.example/lib@1.0"]["reachability"]
        assert found["finding"] == "potential_path" and found["entry"]["class"] == "org.example.Parser"


def test_abstract_redeclarations_in_a_diamond_do_not_create_dispatch_steps():
    app = unit("app", [make_class("app/Main", interface_calls=(("lib/Root", "runTask"), ("lib/Root", "read")))])
    library = unit("lib", [
        make_class("lib/Root", interface=True, declares=("abstract runTask", "abstract read")),
        make_class("lib/Left", interface=True, interfaces=("lib/Root",), declares=("abstract runTask",)),
        make_class("lib/Right", interface=True, interfaces=("lib/Root",), declares=("read",)),
        make_class("lib/Base", declares=("runTask",)),
        make_class("lib/Impl", super_name="lib/Base", interfaces=("lib/Left", "lib/Right"))])
    graph = program(app, library)
    graph.search_assuming()
    assert "lib/Left" not in graph.assumed and library.classes["lib/Left"].declared == ()
    assert "lib/Right" in graph.assumed and graph.makers("lib/Right", "read()V") == ["lib/Impl"]


def test_classpath_resources_keep_names_from_both_locations():
    held = unit("app", resources={"META-INF/spring.factories": "org.lib.One",
                                  "BOOT-INF/classes/META-INF/spring.factories": "org.lib.Two"})
    assert held.resources["META-INF/spring.factories"] == ("org.lib.One", "org.lib.Two")


def test_versioned_services_are_providers():
    library = unit("lib", [make_class("org/lib/Provider")], {
        "META-INF/versions/11/META-INF/services/org.Api": "org.lib.Provider"})
    graph = program(unit("app"), library)
    assert graph.services["org/Api"][0][0] == "org/lib/Provider"


def test_classes_directory_shadows_a_library_even_after_a_root_copy():
    outer = unit("app", [make_class("org/lib/Parser")])
    outer.take("BOOT-INF/classes/org/lib/Parser.class", make_class("org/lib/Parser"))
    graph = program(outer, unit("lib", [make_class("org/lib/Parser")]), scope="app.jar")
    assert graph.shadowed == {"org/lib/Parser": ["lib0"]}


def test_the_vendors_page_gives_the_fix_where_nothing_else_is_cited():
    listed = {"CVE-1": [f"org-lib/lib@{8:040x}"]}
    alone = Dataset(fixes=True, vendor=listed)
    assert FixReader(None, alone)._chosen({"cves": ["CVE-0", "CVE-1"]}) == (
        listed["CVE-1"], "listed as the fix on the vendor's security page")
    assert FixReader(None, alone)._chosen({"cves": ["CVE-2"]}) == ([], "")
    # What the advisory cites goes first, if it is but a pull request.
    pull = "https://github.com/org-lib/lib/pull/9"
    assert FixReader(None, alone)._chosen({"cves": ["CVE-1"], "references": [pull]})[0] == ["org-lib/lib#9"]
    # A patch that is taken for another project's does not stand in its way, and is still told of.
    other = Dataset(nvd=[[commit(7), True]], fixes=True, elsewhere=[commit(7)], reason=fixes.OTHER_REPOSITORY, vendor=listed)
    chosen, how = FixReader(None, other)._chosen({"cves": ["CVE-1"]})
    assert chosen == listed["CVE-1"] and how.startswith("listed as the fix on the vendor's security page; left out as another")


@pytest.mark.parametrize("fix, why", [
    ({}, "nothing_cited"), ({"note": "left out as another repository's"}, "nothing_cited"),
    ({"not_read": [{"url": COMMIT, "reason": "not found"}]}, "not_read"),
    # What was read says nothing of what was not.
    ({"classes": ["org.lib.Elsewhere"], "read": [commit(1)], "not_read": [{"url": COMMIT, "reason": "not found"}]}, "not_read"),
    ({"classes": ["org.lib.Elsewhere"], "read": [COMMIT]}, "not_in_component"), ({"read": [COMMIT]}, "no_main_class")])
def test_without_a_target_it_is_told_what_became_of_the_fix(fix, why):
    reader = types.SimpleNamespace(prepare=lambda wanted: None, fix=lambda advisory, **_: reachability.Fix(**fix))
    found, summary = annotated(library_graph(), {"text": "A flaw."}, reader=reader)
    assert (found["reason_code"], found["no_target_because"]) == ("no_target", why)
    assert found["reason"] == reachability.why_not("no_target", why) and found["reason"].endswith(reachability.NO_TARGET[why])
    assert summary["not_analysed_by_reason"] == {"no_target": 1} and summary["no_target_because"] == {why: 1}
    lines = " ".join(output._reach_lines({"options": {"reachability": True}, "summary": {"reachability": summary}}))
    assert f"no fix or named class 1 ({reachability.NO_TARGET_SHORT[why]} 1)" in lines
    # A result of a version that did not tell them apart.
    del summary["no_target_because"]
    lines = " ".join(output._reach_lines({"options": {"reachability": True}, "summary": {"reachability": summary}}))
    assert "no fix or named class 1" in lines and "class 1 (" not in lines


def test_the_only_marked_patch_left_out_is_explained_without_a_target():
    other = Dataset(nvd=[[commit(7), True]], fixes=True, elsewhere=[commit(7)], reason=fixes.OTHER_REPOSITORY)
    found, _ = annotated(library_graph(), {"cves": ["CVE-1"]}, reader=FixReader(None, other))
    assert found["reason_code"] == "no_target"
    assert found["fix"]["note"] == f"left out as another repository's though marked as the patch: org-lib/lib@{7:040x}"


def test_reading_the_manifest_does_not_launch_the_classes_it_names():
    manifest = "META-INF/MANIFEST.MF"
    app = unit("app", [make_class("app/Reader", strings=("classpath:/" + manifest,))],
               {manifest: "Main-Class: app.Main\nStart-Class: app.Start\n"})
    library = unit("library", [make_class(name) for name in ("app/Main", "app/Start", "lib/Activator", "lib/Agent")],
                   {manifest: "Bundle-Activator: lib.Activator\nPremain-Class: lib.Agent\n"})
    graph = program(app, library)
    graph.search()
    assert set(graph.entries) == {"app/Reader", "app/Main", "app/Start"}
    assert set(graph.best) == set(graph.entries)


def test_nested_sources_in_an_offline_diff_keep_the_old_cache_key(tmp_path):
    old = {"main": [["modified", "java", "core.src.main.java.org.lib.FlawedParser"],
                    ["modified", "java", "core.src.test.java.org.lib.UnusedCodec"]], "reader": 4}
    Net(tmp_path, transport=ScriptedTransport({COMMIT: DIFF})).get_digest(
        COMMIT + ".diff", lambda body: old, "fix classes, reader 4, checked")
    reader = FixReader(Net(tmp_path, offline=True, transport=None))
    found, _ = annotated(library_graph(), {"references": [COMMIT]}, reader=reader)
    assert found["targets"] == ["org.lib.FlawedParser"]
    assert next(iter(reader.diffs.values()))["java_elsewhere"] == 1


LOAD = ("java/lang/Class", "forName")
APPEND = ("java/lang/StringBuilder", "append")
PREFIX = "org.apache.activemq.openwire.v"
SUFFIX = ".MarshallerFactory"


def test_reflective_name_parts_find_only_one_runtime_segment_among_thousands():
    factories = [f"org/apache/activemq/openwire/v{version}/MarshallerFactory" for version in (1, 9, 10, 11, 12)]
    others = ["org/apache/activemq/openwire/v/MarshallerFactory", "org/apache/activemq/openwire/v1/x/MarshallerFactory",
              "org/apache/activemq/openwire/v-/MarshallerFactory", "org/apache/activemq/openwire/v1/Other"]
    library = unit("lib", [make_class(name) for name in factories + others + [f"com/example/T{i}" for i in range(1200)]])
    constants = (PREFIX, SUFFIX, *(f"org.example.unknown{i}." for i in range(500)))
    graph = program(unit("app", [make_class("app/Wire", calls=(LOAD,), virtual=(APPEND,), strings=constants)]), library)
    graph.search()
    assert set(graph.best) == {"app/Wire", *factories}
    for target in factories:
        cost, _, grade, _, _ = graph.best[target]
        how = graph.chain(target)[-1]["how"]
        assert (cost, grade) == ((0, 1, 1), 1)
        assert f'"{PREFIX}"' in how and f'"{SUFFIX}"' in how and "run time" in how and "by name" in how


def test_reflective_name_requires_a_loader_call_and_a_prefix_that_is_not_a_class():
    target = "org/example/plugins/Parser$Handler"
    strings = ("org.example.plugins.", "$Handler")

    def reached(constants=strings, name="app/Main", extra=(), **calls):
        calls["virtual"] = (APPEND, *calls.get("virtual", ()))
        graph = program(unit("app", [make_class(name, strings=constants, **calls)]),
                        unit("lib", [make_class(other) for other in (target, *extra)]))
        return {other for other, _, _, _ in graph.edges(name)}

    loader = (("java/lang/ClassLoader", "loadClass"),)
    assert reached(virtual=loader) == {target}
    assert reached() == reached(unused=(LOAD,)) == reached(handles=(LOAD,)) == set()
    assert reached(calls=(("java/util/ServiceLoader", "load"), ("java/lang/reflect/Method", "invoke"))) == set()
    assert reached(virtual=loader, name=target) == set()
    assert reached(("org.example.", "$Handler"), virtual=loader, extra=("org/example/Parser$Handler",)) == set()
    assert reached(("org.example.plugins.P", "$Handler"), virtual=loader) == {target}
    assert reached(("org.example.plugins.P", "$Handler"), extra=("org/example/plugins/P",),
                   virtual=loader) == {"org/example/plugins/P"}
    assert reached(("org.example.plugins.P",), virtual=loader) == set()
    assert reached(("org.example.plugins.", ".Other"), virtual=loader, extra=("org/example/plugins/X",)) == set()


def test_reflective_package_prefix_limits_and_reserved_packages():
    def edges(prefix, count):
        simple = [prefix.replace(".", "/") + f"Plugin{i}" for i in range(count)]
        app = unit("app", [make_class("app/Main", calls=(LOAD,), virtual=(APPEND,), strings=(prefix,))])
        library = unit("lib", [make_class(name) for name in simple + [simple[0] + "$Inner", simple[0] + "/Nested"]])
        return list(program(app, library).edges("app/Main"))

    matched = edges("org.example.plugins.", 32)
    assert len(matched) == 32 and all(grade == 1 and '"org.example.plugins."' in how and "run time" in how
                                      for _, grade, how, _ in matched)
    assert not edges("org.example.plugins.", 33)
    for prefix in ("java.lang.reflect.", "javax.foo.bar.", "jdk.foo.bar.", "sun.foo.bar.", "com.sun.foo.",
                   "org.example.", "org.example.plugins"):
        assert not edges(prefix, 1)


def test_reflective_name_parts_stay_with_the_copy_that_loads_classes():
    app = unit("app", [make_class("app/Main")])
    app.take("META-INF/versions/11/app/Main.class", make_class("app/Main", strings=(PREFIX, SUFFIX), calls=(LOAD,),
                                                               virtual=(APPEND,)))
    target = "org/apache/activemq/openwire/v1/MarshallerFactory"
    library = unit("lib", [make_class(target)])
    assert target in {name for name, *_ in program(app, library).edges("app/Main")}
    merged = app.classes["app/Main"]
    assert PREFIX in merged.prefixes and SUFFIX in merged.suffixes
    split = unit("app", [make_class("app/Main", calls=(LOAD,), virtual=(APPEND,), strings=(PREFIX,))])
    split.take("META-INF/versions/11/app/Main.class", make_class("app/Main", strings=(SUFFIX,), virtual=(APPEND,),
                                                                 calls=(LOAD,)))
    assert not list(program(split, library).edges("app/Main"))


def test_reflective_name_prefix_preserves_identifier_characters():
    prefix = "org.example.扩展."
    target = "org/example/扩展/Plugin"
    app = unit("app", [make_class("app/Main", strings=(prefix,), calls=(LOAD,), virtual=(APPEND,))])
    graph = program(app, unit("lib", [make_class(target)]))
    assert [name for name, *_ in graph.edges("app/Main")] == [target]
    assert prefix in next(graph.edges("app/Main"))[2]
    plain = unit("app", [make_class("app/Main", strings=(prefix,), virtual=(APPEND,))])
    assert not list(program(plain, graph.units["lib0"]).edges("app/Main"))


def _index(number):
    return number.to_bytes(2, "big")


def _load_string(pool, text):
    return b"\x12" + bytes([pool.string(text)])


def _for_name(pool):
    return b"\xb8" + _index(pool.member(10, *LOAD, "(Ljava/lang/String;)Ljava/lang/Class;")) + b"\x57\xb1"


def _builder(prefix, suffix="", owner="java/lang/StringBuilder"):
    def build(pool, bootstraps):
        append = b"\xb6" + _index(pool.member(10, owner, "append", f"(Ljava/lang/String;)L{owner};"))
        code = b"\xbb" + _index(pool.cls(owner)) + b"\x59\xb7" + _index(pool.member(10, owner, "<init>", "()V"))
        code += _load_string(pool, prefix) + append + b"\x2b" + append
        if suffix:
            code += b"\x13" + _index(pool.string(suffix)) + append
        return code + b"\xb6" + _index(pool.member(10, owner, "toString", "()Ljava/lang/String;")) + _for_name(pool)
    return build


def _loaded_targets(methods, targets):
    app = unit("app", [make_class("app/Loader", extra_methods=methods)])
    graph = program(app, unit("library", [make_class(target) for target in targets]))
    return {name: how for name, grade, how, _ in graph.edges("app/Loader") if grade == 1}


def test_folded_tomcat_class_name_keeps_the_literal_without_loading_the_package():
    prefix = "org.apache.catalina.realm."
    outer = "org/apache/catalina/realm/LockOutRealm"
    nested = outer + "$LockRecord"
    targets = [outer, nested, "org/apache/catalina/realm/FileRealm"]

    def folded(pool, bootstraps):
        load = pool.member(10, "java/lang/ClassLoader", "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
        return (_load_string(pool, prefix) + b"\x4c\x2a" + _load_string(pool, nested.replace("/", "."))
                + b"\xb6" + _index(load) + b"\x57\xb1")

    assert outer in _loaded_targets([_builder(prefix)], targets)
    assert _loaded_targets([folded], targets) == {
        nested: 'is named by its string constant "org.apache.catalina.realm.LockOutRealm$LockRecord"'}


@pytest.mark.parametrize("owner", ["java/lang/StringBuilder", "java/lang/StringBuffer"])
def test_builder_can_assemble_a_simple_class_name_and_a_versioned_factory(owner):
    target = "a/b/c/factory/Plugin"
    assert target in _loaded_targets([_builder("a.b.c.factory.", owner=owner)], [target])
    factories = [f"org/apache/activemq/openwire/v{version}/MarshallerFactory" for version in (1, 2, 12)]
    found = _loaded_targets([_builder(PREFIX, SUFFIX, owner)], factories)
    assert set(found) == set(factories)
    assert all(PREFIX in how and SUFFIX in how for how in found.values())


def test_concat_and_ldc_must_share_a_method_even_for_repeated_operands():
    prefix = "a.b.c.factory."
    target = "a/b/c/factory/Plugin"

    def only_load(pool, bootstraps):
        return _load_string(pool, prefix) + _for_name(pool)

    def concat(pool, bootstraps):
        call = pool.member(10, "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;")
        return b"\xb6" + _index(call) + b"\x57\xb1"

    def both(pool, bootstraps):
        return _load_string(pool, prefix) + b"\x2b" + concat(pool, bootstraps)

    assert target in _loaded_targets([only_load, concat, both], [target])
    assert not _loaded_targets([only_load, concat], [target])


def test_dynamic_concatenation_requires_the_right_bootstrap_and_an_ldc_in_its_method():
    prefix = "a.b.c.factory."
    target = "a/b/c/factory/Plugin"

    def dynamic(owner, literal):
        def build(pool, bootstraps):
            factory = pool.handle(6, owner, "makeConcatWithConstants", "()Ljava/lang/invoke/CallSite;")
            bootstraps.append((factory, (pool.string(prefix),)))
            call = pool.dynamic_call(len(bootstraps) - 1, "makeConcatWithConstants", "()Ljava/lang/String;")
            code = _load_string(pool, prefix) if literal else b""
            return code + b"\xba" + _index(call) + b"\x00\x00" + _for_name(pool)
        return build

    owner = "java/lang/invoke/StringConcatFactory"
    assert target in _loaded_targets([dynamic(owner, True)], [target])
    assert not _loaded_targets([dynamic(owner, False)], [target])
    assert not _loaded_targets([dynamic("example/OtherFactory", True), dynamic(owner, False)], [target])


def test_suffix_outside_the_concatenating_method_is_ignored():
    factory = "org/apache/activemq/openwire/v1/MarshallerFactory"

    def only_suffix(pool, bootstraps):
        return b"\x13" + _index(pool.string(SUFFIX)) + b"\x57\xb1"

    assert factory in _loaded_targets([only_suffix, _builder(PREFIX, SUFFIX)], [factory])
    assert not _loaded_targets([only_suffix, _builder(PREFIX)], [factory])
