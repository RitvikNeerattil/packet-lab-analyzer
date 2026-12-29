"""Can the accuracy suite tell a wrong detector from a right one?

    uv run python tools/mutate_detectors.py

Makes one small edit at a time to the detector source (a comparison, a number, an
and/or, a not), runs the development captures and checks whether the suite fails. It
does when a finding is wrong, a state limit is reported, or the detector crashes. An
edit that changes nothing is a survivor: either it is equivalent to the original, or
the suite has a gap there. Nothing on disk is changed.
"""

import _thread
import ast
import copy
import importlib
import os
import sys
import tempfile
import threading
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import packetlab_testgen.scenarios  # noqa: F401
from packetlab_engine import detectors
from packetlab_engine.analyze import analyze
from packetlab_testgen.capture import Label
from packetlab_testgen.registry import INSTANCES, SCENARIOS, generate, instance_seed

FOLDER = Path(detectors.__file__).parent
ORDER = ("common", "arp", "dns", "snmp", "tcp", "vlan", "__init__")
SECONDS_PER_EDIT = 60
SWAP: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}

type Edit = tuple[str, int, str]
captures: list[tuple[Path, frozenset[Label]]] = []
sources: dict[str, ast.Module] = {}


def edits(tree: ast.Module) -> Iterator[tuple[ast.AST, str]]:
    """Yield every possible edit after applying it to the tree. One per iteration."""
    for node in list(ast.walk(tree)):
        where = f"{getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Compare):
            for i, op in enumerate(node.ops):
                new = SWAP[type(op)]()
                node.ops[i] = new
                yield node, f"{where}: {type(op).__name__} -> {type(new).__name__}"
                node.ops[i] = op
        elif isinstance(node, ast.BoolOp):
            old = node.op
            node.op = ast.Or() if isinstance(old, ast.And) else ast.And()
            yield node, f"{where}: {type(old).__name__} swapped"
            node.op = old
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            node.op = ast.UAdd()
            inner = node.operand
            node.operand = ast.Call(ast.Name("bool", ast.Load()), [inner], [])
            yield node, f"{where}: not removed"
            node.op, node.operand = ast.Not(), inner
        elif isinstance(node, ast.Constant) and type(node.value) is int:
            value = node.value
            node.value = value + 1
            yield node, f"{where}: {value} -> {value + 1}"
            node.value = value


def catalogue() -> list[Edit]:
    return [
        (name, i, text)
        for name in ORDER[:-1]
        for i, (_, text) in enumerate(edits(ast.parse((FOLDER / f"{name}.py").read_text("utf-8"))))
    ]


def load(changed: str | None = None, index: int = -1) -> None:
    for name in ORDER:
        tree = copy.deepcopy(sources[name])
        if name == changed:
            for i, _ in enumerate(edits(tree)):
                if i == index:
                    break
        ast.fix_missing_locations(tree)
        suffix = "" if name == "__init__" else f".{name}"
        module = importlib.import_module(f"packetlab_engine.detectors{suffix}")
        exec(compile(tree, f"<{name}>", "exec"), module.__dict__)  # noqa: S102


def prepare(folder: str) -> None:
    for name in ORDER:
        sources[name] = ast.parse((FOLDER / f"{name}.py").read_text("utf-8"))
    for path in sorted(Path(folder).glob("*.pcap")):
        name, index = path.stem.rsplit("_", 1)
        item = generate(SCENARIOS[name], instance_seed("dev", name, int(index)))
        captures.append((path, frozenset(item.expected)))


def perfect() -> bool:
    for path, expected in captures:
        with path.open("rb") as stream:
            result = analyze(stream)
        found = [(f.type.value, f.key) for f in result.findings]
        if set(found) != expected or len(found) != len(expected) or result.warnings:
            return False
    return True


def outcome(edit: Edit) -> str:
    name, index, _ = edit
    timer = threading.Timer(SECONDS_PER_EDIT, _thread.interrupt_main)
    try:
        timer.start()
        load(name, index)
        return "survived" if perfect() else "wrong"
    except Exception, KeyboardInterrupt:
        return "crashed"  # or an endless loop
    finally:
        timer.cancel()


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        for name, item in SCENARIOS.items():
            for i in range(INSTANCES["dev"]):
                capture = generate(item, instance_seed("dev", name, i))
                capture.write_pcap(Path(folder) / f"{name}_{i}.pcap", nano=item.nano)
        prepare(folder)
        load()
        if not perfect():
            print("The unchanged detectors do not score 100%, so edits prove nothing.")
            return 1
        todo = catalogue()
        workers = max(1, min(8, (os.cpu_count() or 2) - 1))
        with ProcessPoolExecutor(workers, initializer=prepare, initargs=(folder,)) as pool:
            results = list(pool.map(outcome, todo, chunksize=4))
    for (name, _, text), result in zip(todo, results, strict=True):
        if result == "survived":
            print(f"survived  {name}.py:{text}")
    wrong, crashed = results.count("wrong"), results.count("crashed")
    share = 100 * (wrong + crashed) / len(todo)
    print(f"{wrong + crashed} of {len(todo)} edits noticed ({share:.1f}%)")
    print(f"{wrong} gave a wrong result, {crashed} crashed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
