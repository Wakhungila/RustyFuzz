// Compile one Solidity source and print {ContractName: {abi, storageLayout}} as JSON.
// Used by invariant_templates.py to resolve storage slots for the template patterns.
// Usage: NODE_PATH=<dir with solc> node extract_layout.js <source.sol>
const solc = require('solc');
const fs = require('fs');

const file = process.argv[2];
if (!file) {
  console.error('usage: node extract_layout.js <source.sol>');
  process.exit(2);
}
const src = fs.readFileSync(file, 'utf8');
const input = {
  language: 'Solidity',
  sources: { 'Source.sol': { content: src } },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: { '*': { '*': ['abi', 'storageLayout'] } },
  },
};
const out = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (out.errors || []).filter((e) => e.severity === 'error');
if (errors.length) {
  console.error(errors.map((e) => e.formattedMessage).join('\n'));
  process.exit(1);
}
const res = {};
for (const contracts of Object.values(out.contracts || {})) {
  for (const [name, data] of Object.entries(contracts)) {
    if (!data.storageLayout) continue;
    res[name] = { abi: data.abi, storageLayout: data.storageLayout };
  }
}
process.stdout.write(JSON.stringify(res));
