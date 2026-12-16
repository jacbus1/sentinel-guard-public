// Modified for the public source edition, 2026-12-16. See NOTICE.
/** Code Scan help text, kept apart so the translations can import it. */
export const help = `Code Scan
  code scan [folder] [--json] [--sarif <file>] [--sbom <file>]
                                        Scan a folder: secrets, risky code, vulnerable dependencies,
                                        unsafe model files (external tools and OSV are opt-in)
       --staged                         Only the lines staged for commit (used by the git hook)
       --diff <base>                    Only what this branch adds compared with <base> (for pull requests)
       --offline  --no-models  --no-tools  --fail-on <critical|high|medium|low>
  code sbom [folder] [--out <file>]     Write a CycloneDX SBOM, including model files (ML-BOM)
  code hook install|uninstall [repo] [--force]
                                        Scan every commit before it is made
  code tools                            Show which optional scanners are installed
`;
