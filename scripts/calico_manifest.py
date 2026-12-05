#!/usr/bin/env python3
"""Pin Calico's release manifest for the reference cluster of the qualification kit (#389).

REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION. The reference workflow
(.github/workflows/qualification-reference.yml) downloads calico.yaml for one
pinned Calico release and checks its sha256 before this script reads it. This
script then writes the manifest the workflow applies:

- every `image:` line is rewritten from name:tag to name:tag@sha256:<digest>
  from the pin list, so each image is pulled by digest. It refuses a manifest
  image that has no pin, a pin the manifest does not use, and a pin without a
  tag or a digest. It reads the manifest as text, not as YAML, so it refuses
  every line that could spell an image some other way: any line with the word
  "image" (in any case, but not inside a longer name such as imagePullPolicy)
  that is not a plain `image: name:tag` line, such as a quoted key, a space
  before the colon, an explicit `? image` key or a flow mapping; and any line
  with an x, u or U backslash escape or a trailing backslash, with which a
  double-quoted YAML string can spell the word. The same test runs over the
  written manifest, which must have no image left on a tag;
- the calico CNI plugin's configuration gains `policy_setup_timeout_seconds`,
  Calico's documented setting that holds a new pod's containers until its
  policy is programmed (or the timeout passes).

Every other byte of the manifest, line endings included, is left as it was.
The script never fetches anything.

  python scripts/calico_manifest.py --manifest calico.yaml --output calico-pinned.yaml

Values come only from the environment:
  CALICO_IMAGES                        the pins, name:tag@sha256:<64 hex>, separated by whitespace
  CALICO_POLICY_SETUP_TIMEOUT_SECONDS  a whole number of seconds from 1 to 60

Exit status: 0 the pinned manifest was written, 1 refused (nothing is written).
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


def required(name):
    value = os.environ.get(name)
    if value is None:
        raise ManifestError(f"{name} is not set")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--manifest", required=True, type=Path, help="the checked calico.yaml")
    parser.add_argument("--output", required=True, type=Path, help="where to write the pinned manifest")
    arguments = parser.parse_args(argv)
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
