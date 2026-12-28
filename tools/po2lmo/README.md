# po2lmo

Vendored from the OpenWrt LuCI `po2lmo` / `liblmo` sources (Apache License 2.0).
The tool converts the package's `.po` translation into the LuCI `.lmo` format.
It is only a build-time tool and is not installed on the router.

Build locally with:

```sh
cc -O2 -Itools/po2lmo tools/po2lmo/po2lmo.c \
  tools/po2lmo/lib/lmo.c tools/po2lmo/lib/plural_formula.c \
  -o /tmp/po2lmo
```

`tools/build-apk.sh` will compile this vendored source when `PO2LMO` is not set.
