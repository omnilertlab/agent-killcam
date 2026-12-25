#!/usr/bin/env node
import { run, EXIT } from "../dist/cli.js";
run(process.argv.slice(2)).then(({ code, stdout, stderr }) => {
  if (stdout) process.stdout.write(stdout);
  if (stderr) process.stderr.write(stderr);
  process.exitCode = code;
}).catch((e) => {
  process.stderr.write(`agent-killcam: ${e.message}\n`);
  process.exitCode = EXIT.error;
});
