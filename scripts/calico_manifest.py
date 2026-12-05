#!/usr/bin/env python3
"""Pin Calico's release manifest for the reference cluster of the qualification kit (#389).

REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION. The reference workflow
(.github/workflows/qualification-reference.yml) downloads calico.yaml for one
pinned Calico release and checks its sha256 before this script reads it. The
script has two modes.

Pinning (--manifest, --output) writes the manifest the workflow applies:

- every `image:` line is rewritten from name:tag to name:tag@sha256:<digest>
  from the pin list, so each image is pulled by digest. It refuses a manifest
  image that has no pin, a pin the manifest does not use, and a pin without a
  tag or a digest. This step reads the manifest as text, not as YAML, so it is
  a first line of defence only: it refuses the other spellings of an image key
  it knows of (any line with the word "image", in any case but not inside a
  longer name such as imagePullPolicy, that is not a plain `image: name:tag`
  line, and any line with an x, u or U backslash escape or a trailing
  backslash), but YAML has more ways to spell a key than a text test can know,
  so it does not prove that every image is pinned;
- the calico CNI plugin's configuration gains `policy_setup_timeout_seconds`,
  Calico's documented setting that holds a new pod's containers until its
  policy is programmed (or the timeout passes).

Every other byte of the manifest, line endings included, is left as it was.

The check (--check-rendered) is the authoritative one. It reads what
`kubectl create --dry-run=client --output json` printed for the pinned
manifest, that is kubectl's own parse of it, before anything is applied: a
stream of JSON objects or one object of kind List with `items`. In every
object except a CustomResourceDefinition (whose `image` keys are names in a
schema), every value under a key named exactly `image` must be one of the
pins, the full name:tag@sha256:<64 hex> string. Every pin must be used, and
at least one object must have containers. Every object must also be of a kind,
at an API version, that the pinned release's manifest is known to hold
(KNOWN_KINDS). An object of any other kind is refused whatever it holds: an
admission webhook configuration or an admission policy, for one, could change
the pods and images the cluster runs after this check has passed. An object of
a known kind that carries a top-level `items` field is refused too: Kubernetes'
decoder reads any object with that field as a list of further objects, whatever
its kind says. On a refusal it prints one line for each offending object, with
at most its API version, kind and name (kind and name for an image), control
and other unusual characters replaced and each field cut to 80 characters. Its
last line names every reason that applies: how many objects name an image that
is not a pin, are of an unknown kind or carry `items`, that no object has
containers, and how many pins are unused, with the first of those, which comes
from the pin list. Output that cannot be read as JSON objects is refused in one
line. It never prints the manifest.

The script never fetches anything.

  python scripts/calico_manifest.py --manifest calico.yaml --output calico-pinned.yaml
  python scripts/calico_manifest.py --check-rendered calico-rendered.json

Values come only from the environment:
  CALICO_IMAGES                        the pins, name:tag@sha256:<64 hex>, separated by whitespace
  CALICO_POLICY_SETUP_TIMEOUT_SECONDS  a whole number of seconds from 1 to 60 (pinning only)

Exit status: 0 the pinned manifest was written or the rendered objects passed,
1 refused (when pinning, nothing is written), 2 usage error.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

NAME = r"[a-z0-9]+(?:[._/-][a-z0-9]+)*"
TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
PIN = re.compile(rf"({NAME}:{TAG})@(sha256:[0-9a-f]{{64}})")
IMAGE_LINE = re.compile(rf"^(\s*(?:-\s+)?image:[ ]+)({NAME}:{TAG})([ ]*)$")
# The word "image" on its own, in any case: any YAML key Kubernetes reads as `image` contains it
# unless it is spelled with escapes, which ESCAPE refuses. imagePullPolicy does not match.
IMAGE_WORD = re.compile(r"(?<![A-Za-z0-9_])image(?![A-Za-z0-9_])", re.I)
# A double-quoted YAML string can spell any letter with an x, u or U escape, and joins its next
# line without a space after a trailing backslash.
ESCAPE = re.compile(r"\\[xuU]|\\$")
PINNED_LINE = re.compile(rf"^\s*(?:-\s+)?image:[ ]+{NAME}:{TAG}@sha256:[0-9a-f]{{64}}[ ]*$")
CALICO_PLUGIN = re.compile(r'^(\s+)"type": "calico",$')
TIMEOUT_KEY = "policy_setup_timeout_seconds"
CNI_CONFIG = re.compile(r"^  cni_network_config: \|-\r?\n((?:    .*\r?\n)+)", re.M)
MAX_TIMEOUT_SECONDS = 60
# Every (apiVersion, kind) in manifests/calico.yaml of the pinned release, v3.33.1: 38 objects. The
# check refuses an object of any other kind, or of one of these kinds at another API version. A
# release whose manifest holds a new kind therefore stops the reference run until someone has read
# what that kind does and added it here, and to docs/deployment/dependency-controls.md.
KNOWN_KINDS = frozenset({
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
    ("apps/v1", "DaemonSet"),
    ("apps/v1", "Deployment"),
    ("policy/v1", "PodDisruptionBudget"),
    ("rbac.authorization.k8s.io/v1", "ClusterRole"),
    ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"),
    ("v1", "ConfigMap"),
    ("v1", "ServiceAccount"),
})


class ManifestError(Exception):
    """The manifest or a value cannot be pinned safely; nothing is written."""


def parse_pins(value):
    """The pin list as {name:tag: sha256:digest}."""
    pins = {}
    for item in value.split():
        match = PIN.fullmatch(item)
        if match is None:
            raise ManifestError(f"pin {item!r} is not name:tag@sha256:<64 hex>")
        if match.group(1) in pins:
            raise ManifestError(f"image {match.group(1)} is pinned twice")
        pins[match.group(1)] = match.group(2)
    if not pins:
        raise ManifestError("there are no pins")
    return pins


def parse_timeout(value):
    if not re.fullmatch(r"[1-9][0-9]*", value) or int(value) > MAX_TIMEOUT_SECONDS:
        raise ManifestError(f"the policy setup timeout must be a whole number of seconds from 1 to {MAX_TIMEOUT_SECONDS}")
    return int(value)


def split_ending(line):
    body = line.rstrip("\r\n")
    return body, line[len(body):]


def pin_images(text, pins):
    """Rewrite every image line to its pinned digest; refuse anything that is not pinned exactly once."""
    lines, used = [], set()
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        body, ending = split_ending(line)
        if ESCAPE.search(body):
            raise ManifestError(f"line {number} has an x, u or U escape or a trailing backslash, "
                                "which could spell an image key this script does not read")
        if not IMAGE_WORD.search(body):
            lines.append(line)
            continue
        match = IMAGE_LINE.fullmatch(body)
        if match is None:
            raise ManifestError(f"line {number} names an image in a form this script does not read, "
                                "not name:tag on its own image: line")
        image = match.group(2)
        if image not in pins:
            raise ManifestError(f"image {image} on line {number} has no pin")
        used.add(image)
        lines.append(f"{match.group(1)}{image}@{pins[image]}{match.group(3)}{ending}")
    if not used:
        raise ManifestError("the manifest names no image")
    unused = sorted(set(pins) - used)
    if unused:
        raise ManifestError(f"pin {unused[0]} is not used by the manifest")
    pinned = "".join(lines)
    for line in pinned.splitlines():
        if ESCAPE.search(line) or (IMAGE_WORD.search(line) and not PINNED_LINE.fullmatch(line)):
            raise ManifestError("an image would be applied by tag")
    return pinned


def set_policy_setup_timeout(text, seconds):
    """Add policy_setup_timeout_seconds to the one calico plugin of the CNI configuration."""
    if TIMEOUT_KEY in text:
        raise ManifestError(f"the manifest already sets {TIMEOUT_KEY}")
    lines = text.splitlines(keepends=True)
    found = [index for index, line in enumerate(lines) if CALICO_PLUGIN.fullmatch(split_ending(line)[0])]
    if len(found) != 1:
        raise ManifestError(f"the manifest has {len(found)} calico CNI plugin entries, not one")
    index = found[0]
    indent = CALICO_PLUGIN.fullmatch(split_ending(lines[index])[0]).group(1)
    lines.insert(index + 1, f'{indent}"{TIMEOUT_KEY}": {seconds},{split_ending(lines[index])[1]}')
    configured = "".join(lines)
    block = CNI_CONFIG.search(configured)
    try:
        # __CNI_MTU__ is the one bare placeholder calico-node's install-cni fills in.
        plugins = json.loads(block.group(1).replace("__CNI_MTU__", "0"))["plugins"] if block else []
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise ManifestError("the CNI configuration is not valid JSON after the change") from error
    calico = [plugin for plugin in plugins if isinstance(plugin, dict) and plugin.get("type") == "calico"]
    if len(calico) != 1 or calico[0].get(TIMEOUT_KEY) != seconds:
        raise ManifestError("the calico plugin of cni_network_config does not carry the policy setup timeout")
    return configured


def rendered_objects(text):
    """The objects kubectl printed: concatenated JSON documents, each an object, a List's items flattened."""
    decoder, objects, position = json.JSONDecoder(), [], 0
    while True:
        while position < len(text) and text[position] in " \t\r\n":
            position += 1
        if position == len(text):
            break
        try:
            document, position = decoder.raw_decode(text, position)
        except json.JSONDecodeError as error:
            raise ManifestError(f"the rendered output is not JSON at character {error.pos}") from None
        except (ValueError, RecursionError) as error:
            # A number too long to convert, or nesting too deep for the parser: not kubectl's output.
            raise ManifestError(f"the rendered output is not JSON this script reads: {type(error).__name__}") from None
        pending = [document]
        while pending:
            item = pending.pop(0)
            if not isinstance(item, dict):
                raise ManifestError("the rendered output holds something that is not an object")
            if item.get("kind") == "List" and isinstance(item.get("items"), list):
                pending.extend(item["items"])
            else:
                objects.append(item)
    if not objects:
        raise ManifestError("the rendered output holds no object")
    return objects


def is_schema(item):
    """A CustomResourceDefinition, whose `image` keys are property names in its schema, not images."""
    return (item.get("kind") == "CustomResourceDefinition"
            and str(item.get("apiVersion", "")).startswith("apiextensions.k8s.io/"))


def walk(value):
    """Every (key, value) pair in a JSON value, at any depth."""
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            for key, child in current.items():
                yield key, child
                pending.append(child)
        elif isinstance(current, list):
            pending.extend(current)


def known_kind(item):
    """Whether an object is of a kind, at an API version, that the pinned manifest is known to hold."""
    version, kind = item.get("apiVersion"), item.get("kind")
    return isinstance(version, str) and isinstance(kind, str) and (version, kind) in KNOWN_KINDS


def printable(part, also=""):
    """An identifying field, safe to print: its plain characters only, and never more than 80."""
    return re.sub(rf"[^A-Za-z0-9._{also}-]", "?", part)[:80] if isinstance(part, str) else "?"


def label(item):
    """kind/name of an object, printable: never more than the two identifying fields."""
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    return "/".join(printable(part) for part in (item.get("kind"), metadata.get("name")))


def check_rendered(text, pins):
    """Check kubectl's own parse of the pinned manifest: (objects, image references) on success."""
    allowed = {f"{image}@{digest}" for image, digest in pins.items()}
    objects = rendered_objects(text)
    used, offending, unknown, carriers, references, workloads = set(), [], [], [], 0, 0
    for item in objects:
        if not known_kind(item):
            unknown.append(f"{printable(item.get('apiVersion'), also='/')} {label(item)}")
        elif "items" in item:
            # Kubernetes' decoder reads any object with an `items` field as a list of further objects.
            carriers.append(f"{printable(item.get('apiVersion'), also='/')} {label(item)}")
        if is_schema(item):
            continue
        bad = False
        for key, value in walk(item):
            if key == "containers" and isinstance(value, list) and value:
                workloads += 1
            if key != "image":
                continue
            references += 1
            if isinstance(value, str) and value in allowed:
                used.add(value)
            else:
                bad = True
        if bad:
            offending.append(label(item))
    for name in offending:
        print(f"calico_manifest: an image that is not a pin, in {name}", file=sys.stderr)
    for name in unknown:
        print(f"calico_manifest: a kind the pinned manifest is not known to hold: {name}", file=sys.stderr)
    for name in carriers:
        print(f"calico_manifest: an object that is not a List carries items: {name}", file=sys.stderr)
    reasons = [f"{len(names)} rendered object(s) {reason}" for names, reason in (
        (offending, "name an image that is not exactly a pin"),
        (unknown, "are of a kind the pinned Calico manifest is not known to hold"),
        (carriers, "are not a List and carry items")) if names]
    if not workloads:
        reasons.append("the rendered output has no object with containers")
    unused = sorted(allowed - used)
    if unused:
        reasons.append(f"{len(unused)} pin(s) are not used by the rendered objects, such as {unused[0]}")
    if reasons:
        # Every reason that applies, in one line: none of them hides another.
        raise ManifestError("; ".join(reasons))
    return len(objects), references


def required(name):
    value = os.environ.get(name)
    if value is None:
        raise ManifestError(f"{name} is not set")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--manifest", type=Path, help="the checked calico.yaml")
    parser.add_argument("--output", type=Path, help="where to write the pinned manifest")
    parser.add_argument("--check-rendered", type=Path, metavar="FILE",
                        help="check kubectl's client dry-run JSON of the pinned manifest instead")
    arguments = parser.parse_args(argv)
    if arguments.check_rendered is not None:
        if arguments.manifest is not None or arguments.output is not None:
            parser.error("--check-rendered takes no --manifest or --output")
        try:
            pins = parse_pins(required("CALICO_IMAGES"))
            try:
                text = arguments.check_rendered.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as error:
                raise ManifestError(f"cannot read the rendered output: {type(error).__name__}") from None
            objects, references = check_rendered(text, pins)
        except ManifestError as error:
            print(f"calico_manifest: refused: {error}", file=sys.stderr)
            return 1
        print(f"kubectl's parse of the pinned manifest: {objects} objects, each of a known kind, "
              f"{references} image references, each exactly a pin")
        return 0
    if arguments.manifest is None or arguments.output is None:
        parser.error("pinning needs both --manifest and --output")
    try:
        pins = parse_pins(required("CALICO_IMAGES"))
        seconds = parse_timeout(required("CALICO_POLICY_SETUP_TIMEOUT_SECONDS"))
        try:
            text = arguments.manifest.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ManifestError(f"cannot read the manifest: {error}") from error
        pinned = set_policy_setup_timeout(pin_images(text, pins), seconds)
    except ManifestError as error:
        print(f"calico_manifest: refused: {error}", file=sys.stderr)
        return 1
    arguments.output.write_bytes(pinned.encode("utf-8"))
    for image, digest in pins.items():
        print(f"pinned {image}@{digest}")
    print(f"set the calico CNI plugin's {TIMEOUT_KEY} {seconds}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
