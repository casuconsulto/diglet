# diglet

an applet that digs. drop any file in; diglet identifies what
it actually is, extracts everything interesting its format
carries, and surfaces patterns across the facts.

layer 0: identification + extraction + patterns. audits are
layer 1, a later layer that will declare requirements
against the capability vocabulary defined here.

## run it

```
node bin/diglet.js photo.jpg          # human summary
node bin/diglet.js --json photo.jpg   # full report
cat file.bin | node bin/diglet.js -   # stdin
npm start                             # http api + drop zone on :8787
npm test                              # test suite
```

no dependencies, no external binaries. node >= 20 builtins
only; parsing is done in code.

## api

stateless: bytes in, report out, bytes discarded. nothing is
stored, no temp files, no content in logs. the drop-zone page
captures the file client-side only (object url preview), and
can download a self-contained report page with the file
embedded as a data url — generated in the browser, stored
nowhere by diglet.

- `POST /api/dig` — raw file bytes as the body, filename in
  the `x-filename` header (or `?filename=`). returns the
  report json. 64mb cap.
- `GET /` — drop-zone page over the same api.
- `GET /api/plugins` — plugin list.
- `GET /healthz`

the parse runs in a worker thread with a time and memory
cap. hostile files are the input class.

## how it works

- **identification** by magic bytes first. the extension is
  a hint; extension-vs-magic mismatch is a finding.
- **filetype plugins** extract normalized facts and
  advertise capabilities from observation — what this file
  actually has, not what the format could carry. v1: png, jpeg, webp, tiff, wav, mp3 (id3), pdf, zip, plus a generic
  extractor that runs on everything (hashes, entropy,
  strings, embedded-signature carving).
- **caps** are structured `domain:kind:source`, e.g.
  `meta:timestamp:exif`, `container:entries:zip`. layer 1
  audits will state the information type and source type
  they require; the file's advertised caps decide whether
  an audit can run.
- **facts** are `{ kind, value, source, cap, offset? }`.
- **presenters** claim facts by cap and render human sections
  (`report.presentation`). declarative first: a presenter is
  data — claims, row mode (`kv` / `each` templates /
  `aggregate` / `fields`), enum + unit formatters — so custom
  presenters are plain json (`GET /api/presenters` lists the
  registry; `POST /api/dig` accepts `x-presenters:
  base64url(json)` definitions that claim ahead of the
  built-ins). programmatic second: a presenter may carry a
  `render()` escape hatch in-process for what templates can't
  say (map links, conditional rows); code is never accepted
  over the wire.
- **strings** are a first-class output: `report.strings`
  carries the actual strings (offset + encoding, ascii and
  utf-16le at both alignments), capped at 2000 stored with the
  true total always counted. the web strings pane re-extracts
  the full list client-side from the captured file and
  searches/filters it in the tab; `diglet --strings` prints
  them from the cli.
- **container expansion**: entries a plugin can hand back as
  bytes (zip store/deflate, gzip, tar, rar stored) are dug
  recursively — `report.children[]` each carries a full nested
  report, depth-capped at 3 with a shared child/byte budget so
  zip bombs stay boring. entries that can't expand say why
  (rar-compressed, unusual zip method, budget). the web facts
  pane renders children as expandable sections; the cli
  indents nested summaries.
- **extractors** cover tracker modules (mod/xm/it/s3m),
  chiptune (spc/nsf/nsfe/gbs/sid/vgm/psf/ay/hes/kss/sap/midi),
  and flac/ogg/mp4/ebml/gif/bmp/elf/pe/gzip/7z/xz/zstd/
  sqlite/wasm headers and metadata.
- **patterns** run over facts + identity: mismatch,
  timestamp disagreement, embedded files, trailing data,
  interesting strings, entropy spikes, metadata absence,
  truncation. a pattern is a finding with evidence, not a
  verdict.

## layout

- `src/dig.js` — core: bytes in, report out
- `src/identify.js` — magic sniffing, extension hints
- `src/plugins.js` — filetype extractors + generic
- `src/exif.js` — exif/tiff parser (ifd0/exif/gps/interop/ifd1),
  icc profile + xmp extraction, shared by jpeg/png/webp/tiff
- `src/patterns.js` — pattern layer over facts
- `src/present.js` — presentation layer: cap presenters claim
  facts and render human sections (report.presentation); the
  web facts pane, cli summary, and embedded report all read it
- `src/run.js` / `src/worker.js` — sandboxed parse
- `src/server.js` — stateless http api + drop zone
- `bin/diglet.js` — cli
- `test/` — synthetic-fixture test suite

spec: `diglet.md` in the casuconsulto specs repo.

live at https://diglet.casuconsulto.click (canonical serves
the preview build; also diglet.preview.casuconsulto.click).
deploys go through the deploy-budget driver manifest
`diglet`, preview channel.
