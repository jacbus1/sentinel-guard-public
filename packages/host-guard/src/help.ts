/** Host Guard help text, kept apart so the translations can import it. */
export const help = `Host Guard
  scan [--project <dir>]... [--json]    Check this machine now: open ports, services without a password,
                                        Docker ports, and project folders (.env, debug mode, CORS, keys)
  assets add <url> | verify <id> | list | remove <id>
                                        Register a website you own and prove it is yours
  site check <id|url>                   Check a verified website now (TLS, headers, exposed files)
  logs check <file>                     Look for attacks in an existing log file
  blocks list | unblock <ip>            Show or lift IP blocks
  fim baseline | check                  Record or compare fingerprints of watched files
`;
