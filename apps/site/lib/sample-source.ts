/**
 * Where a committed sample came from (sample-reports: "Public-repository samples
 * carry attribution"). A sample sealed from a public GitHub repository names it,
 * links to it and shows the scanned commit; a synthetic fixture (`file://` subject)
 * has no public source and returns `null`.
 */
export interface PublicSampleSource {
  /** `owner/repo`. */
  repo: string;
  /** `https://github.com/owner/repo`. */
  url: string;
  /** Full scanned commit, when the envelope carries one. */
  commit: string | null;
  /** First seven characters of the scanned commit, or `unknown`. */
  commitShort: string;
  /** Link to the scanned commit, when known. */
  commitUrl: string | null;
}

const GITHUB_REPO = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;

export function publicSampleSource(meta: {
  repoUrl?: string;
  repoSha?: string;
}): PublicSampleSource | null {
  const m = GITHUB_REPO.exec(String(meta.repoUrl ?? "").trim());
  if (!m) return null;
  const repo = `${m[1]}/${m[2]}`;
  const url = `https://github.com/${repo}`;
  const sha = String(meta.repoSha ?? "").trim();
  const commit = /^[0-9a-f]{7,40}$/i.test(sha) ? sha : null;
  return {
    repo,
    url,
    commit,
    commitShort: commit ? commit.slice(0, 7) : "unknown",
    commitUrl: commit ? `${url}/commit/${commit}` : null,
  };
}
