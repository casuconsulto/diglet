# diglet

file forensics applet, layer 0: identify by magic, extract
facts via filetype plugins, advertise caps from observation,
surface patterns. cli core, stateless http api, drop-zone
skin. audits are layer 1 (separate spec, not built).

- spec: specs repo `diglet.md` (+ provenance twin)
- tests: `npm test` (13 synthetic-fixture tests)
- run: `node bin/diglet.js <file>`, `npm start` for api+web
- placement: standalone property + this casu stub, pending
  oz's call; no deploy yet, preview-first when it gets one
