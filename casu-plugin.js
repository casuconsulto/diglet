/** vendored casu plug-in for diglet: declares local facts only; casu declares policy/gates. stub created at project birth 2026-12-24 per new-infra rule; placement (standalone vs casu module) pending oz's call. */
export default {
  project: 'diglet',
  projects: ['diglet'],
  type: 'tool',
  tier: 'personal',
  traits: ['stateless-api', 'no-external-binaries'],
  workpaths: ['doctor-core'],
  kb: [],
  doctorChecks: ['index', 'docs', 'tests', 'plugin', 'git-enrollment', 'discord-git-logging'],
  locations: {
    index: 'index.md',
    plugin: 'casu-plugin.js',
    readme: 'README.md',
    docs: 'docs/',
    tests: 'test/',
  },
  hosts: {},
};
