"""The examples of NIST for KMAC and KMACXOF (SP 800-185).

From ``KMAC_samples.pdf`` (sha256 445ee87689670da2bee611e88b765f22a43b4155295fd7f1cddea0ac671b24e1)
and ``KMACXOF_samples.pdf`` (sha256
ba8432a008c998f6d27013bc7dbeabc793c114048da36861a285776200fc2959) of
https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
"""

from __future__ import annotations

from typing import NamedTuple

KEY = bytes(range(0x40, 0x60))
_SHORT = bytes(range(4))
_LONG = bytes(range(200))
_CUSTOM = b"My Tagged Application"


class Example(NamedTuple):
    number: int
    strength: int
    data: bytes
    custom: bytes
    kmac: str
    kmac_xof: str


EXAMPLES = (
    Example(
        1,
        128,
        _SHORT,
        b"",
        "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
        "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35",
    ),
    Example(
        2,
        128,
        _SHORT,
        _CUSTOM,
        "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5",
        "31a44527b4ed9f5c6101d11de6d26f0620aa5c341def41299657fe9df1a3b16c",
    ),
    Example(
        3,
        128,
        _LONG,
        _CUSTOM,
        "1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230",
        "47026c7cd793084aa0283c253ef658490c0db61438b8326fe9bddf281b83ae0f",
    ),
    Example(
        4,
        256,
        _SHORT,
        _CUSTOM,
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a"
        "351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
        "1755133f1534752aad0748f2c706fb5c784512cab835cd15676b16c0c6647fa96faa7af634a0bf8f"
        "f6df39374fa00fad9a39e322a7c92065a64eb1fb0801eb2b",
    ),
    Example(
        5,
        256,
        _LONG,
        b"",
        "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691589d27cf5e15369c"
        "bbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69",
        "ff7b171f1e8a2b24683eed37830ee797538ba8dc563f6da1e667391a75edc02ca633079f81ce12a2"
        "5f45615ec89972031d18337331d24ceb8f8ca8e6a19fd98b",
    ),
    Example(
        6,
        256,
        _LONG,
        _CUSTOM,
        "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d970fbacfde50033ae"
        "a585f1a2708510c32d07880801bd182898fe476876fc8965",
        "d5be731c954ed7732846bb59dbe3a8e30f83e77a4bff4459f2f1c2b4ecebb8ce67ba01c62e8ab857"
        "8d2d499bd1bb276768781190020a306a97de281dcc30305d",
    ),
)
