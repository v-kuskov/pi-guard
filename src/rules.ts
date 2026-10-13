// Secret-material file names, shared with the file-tool guards in file-guard.ts.
const SECRET_PATH_RE = [
  /(^|[/\\])\.ssh([/\\]|$)/,
  /(^|[/\\])id_(rsa|dsa|ecdsa|ed25519)/,
  /\.gnupg/i,
  /\.aws[/\\]credentials/i,
  /(^|[/\\])\.env$/,
  /(^|[/\\])\.netrc$/i,
  /application_default_credentials\.json/i,
  /\.(npmrc|pypirc|pgpass)$/i,
];

/** Whether a path name unambiguously names secret material (key files, credential stores). */
export function isSecretPath(arg: string): boolean {
  return SECRET_PATH_RE.some((re) => re.test(arg));
}
