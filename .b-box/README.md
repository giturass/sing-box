# B-box core

This branch builds on SagerNet/sing-box `v1.15.0-beta.8` (`6ce13cc0689d78a035b90d350103a7a5ac3f592c`). [B-box](https://github.com/giturass/B-box) consumes the patched core and libbox bindings as the `core` git submodule. [libbox.md](https://github.com/giturass/B-box/blob/newui/libbox.md) documents the differences and their tests.

| Path | Content |
| --- | --- |
| `sing-tun/` | `github.com/sagernet/sing-tun` `v0.9.7-0.20261231030758-d68d7f3ac45d` with `patches/sing-tun-android-ingress.patch` and its regression test |
| `regexp2/` | `github.com/dlclark/regexp2/v2` `v2.11.0` with `patches/regexp2-cancel.patch` and `bbox_context.go` |
| `goja/` | `github.com/dop251/goja` `v0.0.0-20261102223426-a177d211bf60` with `patches/goja-regexp-cancel.patch` and `bbox_regexp_interrupt.go` |
| `patches/` | The dependency patches above, kept for rebasing when a pinned dependency changes |
| `xhttp/` | Provenance of the XHTTP and VLESS Encryption port |
| `verify.py` | Checks every copy against the module hash of its pinned version |

`go.mod` points the three modules at these copies with local `replace` directives. `python3 .b-box/verify.py` reverses each patch on a scratch copy of the tracked files, checks the required version in `go.mod`, removes the files B-box adds and compares the result with the Go module hash (`h1`) of the pinned version; B-box's core setup runs it before every test and build.

To move to a new sing-box tag, rebase the commits after the upstream tag onto it. To change a pinned dependency, replace its copy with the new module source, reapply the matching patch and update the version and hash in `verify.py`. Add a copy with `git add -f`: sing-tun and regexp2 ignore files that they ship.

Android bindings use upstream `go tool sing-ffi build experimental/libbox/ffi.json --platform android-main`; the B-box config removes the legacy platform, adds `with_xhttp`, and retains Tailscale SSH and Taildrop. The official sing-vmess module now keeps Vision addresses as `unsafe.Pointer` and uses `unsafe.Add`, so the old local copy and pointer patch are removed.
