#!/usr/bin/env node
// Modified for the public source edition, 2026-12-16. See NOTICE.
import { main } from "./cli.js";
import { tr } from "./i18n.js";

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code;
  },
  (err: Error) => {
    console.error(tr("Error: {message}", { message: err.message }));
    process.exit(1);
  },
);
