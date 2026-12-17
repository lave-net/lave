"""Build the same loopback probes against two Lave commits in a fresh directory.

Requires git, tar, Python 3.10+ and a Rust toolchain. Only the Rust tree
is exported. Cargo resolves each revision using its own existing lockfile.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path("Rust/crates/lave-runtime")
EXAMPLES = ("kernel_latency", "direct_latency", "relay_latency", "reuse_latency")
FIXTURES = ("anytls_client/history_probe", "dns_runtime/encrypted_tests",
            "dns_runtime/fallback_tests")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(ref, directory):
    revision = git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()
    source = directory / "source"
    source.mkdir(parents=True)
    archive = git("archive", "--format=tar", revision, "Rust")
    subprocess.run(["tar", "-xf", "-"], cwd=source, input=archive, check=True)

    # Earlier commits do not contain the probes. Copy only example binaries
    # and test modules, never the measured production implementations.
    files = [Path("examples", name + ".rs") for name in EXAMPLES]
    files.append(Path("examples/support/loopback.rs"))
    files.extend(Path("src", name + ".rs") for name in FIXTURES)
    for path in files:
        dest = source / RUNTIME / path
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT / RUNTIME / path, dest)
    for fixture in FIXTURES:
        module, name = fixture.split("/")
        parent = source / RUNTIME / "src" / (module + ".rs")
        declaration = f"mod {name};"
        if declaration not in parent.read_text().splitlines():
            with parent.open("a") as file:
                file.write(f'\n#[cfg(all(test, feature = "perf-probe"))]\n{declaration}\n')
    return source / "Rust", {
        "revision": revision,
        "rustc": subprocess.check_output(["rustc", "-Vv"], text=True, cwd=source / "Rust"),
        "probes": {str(p): digest(source / RUNTIME / p) for p in files},
        "cargo_lock": digest(source / "Rust/Cargo.lock"),
    }


def build(ref, directory):
    source, info = prepare(ref, directory)
    target = directory / "target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    options = ["--release", "--locked", "-p", "lave-runtime", "--no-default-features",
               "--features", "perf-probe", "--message-format=json-render-diagnostics"]
    for command, selected, flags in [
        ("build", {n: n for n in EXAMPLES}, [arg for n in EXAMPLES for arg in ("--example", n)]),
        ("test", {"lave_runtime": "runtime-tests"}, ["--lib", "--no-run"]),
    ]:
        proc = subprocess.run(["cargo", command, *options, *flags], env=env, cwd=source,
                              stdout=subprocess.PIPE, text=True, check=True)
        found = set()
        for line in proc.stdout.splitlines():
            item = json.loads(line)
            if item.get("reason") != "compiler-artifact" or not item.get("executable"):
                continue
            name = item["target"]["name"]
            if name in selected:
                shutil.copy2(item["executable"], directory / selected[name])
                found.add(name)
        if found != selected.keys():
            raise RuntimeError(f"missing artifacts: {selected.keys() - found}")
    info["binaries"] = {n: digest(directory / n) for n in (*EXAMPLES, "runtime-tests")}
    (directory / "build.json").write_text(json.dumps(info, indent=2) + "\n")
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", default="HEAD")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    before = build(args.before, dest / "before")
    after = build(args.after, dest / "after")
    if before["probes"] != after["probes"] or before["rustc"] != after["rustc"]:
        raise RuntimeError("probe source or Rust toolchain changed during the build")
    print("Built", before["revision"], "and", after["revision"], "in", dest)


if __name__ == "__main__":
    main()
