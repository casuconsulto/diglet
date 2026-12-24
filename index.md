# diglet

file forensics applet, layer 0: identify by magic, extract
facts via filetype plugins, advertise caps from observation,
surface patterns. cli core, stateless http api, drop-zone
skin. audits are layer 1 (separate spec, not built).

- live: https://diglet.casuconsulto.click (canonical serves
  the preview build; switch mode preview, no separate prod
  build) + https://diglet.preview.casuconsulto.click
- deploy: driver manifest `diglet` in deploy-budget
  registry; preview_service channel, one node unit
  (`diglet`, 127.0.0.1:8147) behind caddy for both hosts;
  always-on lazy classification, cap 320mb
- spec: specs repo `diglet.md` (+ provenance twin)
- tests: `npm test` (15 pass, 4 todo pinning img-5029 gaps)
- run: `node bin/diglet.js <file>`, `npm start` for api+web
- placement: standalone property (oz named the canonical
  host 2026-12-24) + stub casu module
