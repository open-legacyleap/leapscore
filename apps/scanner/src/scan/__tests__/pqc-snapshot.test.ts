/** add-pqc-readiness-indicators 3.1/3.3 — vendored PQC-support snapshot
 * (spec: offline-data-snapshots "Vendored crypto-library PQC-support data"). */
import { describe, it, expect } from 'vitest';
import { PQC_SNAPSHOT_VERSION, pqcEntries, resolvePqc, snapshotVersions } from '../snapshots';
import { computeScoreFingerprint } from '../scoring/fingerprint';

describe('pqc snapshot shape', () => {
  it('carries a content-hash version id and an upstream URL per entry', () => {
    expect(PQC_SNAPSHOT_VERSION).toMatch(/^pqc-\d{4}\.\d{2}-[0-9a-f]{12}$/);
    expect(pqcEntries().length).toBeGreaterThan(10);
    for (const e of pqcEntries()) {
      expect(e.source_url).toMatch(/^https:\/\//);
      expect(['library', 'runtime']).toContain(e.kind);
      if (e.pqc_min_version == null) expect(e.algorithms).toEqual([]);
      else expect(e.algorithms.length).toBeGreaterThan(0);
    }
  });

  it('seeds the design D7 libraries, including the confirmed Node and pyca versions', () => {
    const key = (eco: string, pkg: string) => pqcEntries().find((e) => e.ecosystem === eco && e.package === pkg)?.pqc_min_version;
    expect(key('native', 'openssl')).toBe('3.5.0');
    expect(key('java', 'org.bouncycastle:bcprov-jdk18on')).toBe('1.79');
    expect(key('go', 'go-stdlib')).toBe('1.24');
    expect(key('js', 'node')).toBe('24.7.0');
    expect(key('py', 'cryptography')).toBe('49.0.0');
    expect(key('rust', 'ml-kem')).toBeTruthy();
  });
});

describe('improve-crypto-rule-accuracy D9 rows', () => {
  const rows: Array<[string, string, string | null]> = [
    ['go', 'golang.org/x/crypto', '0.39.0'],
    ['java', 'io.jsonwebtoken:jjwt', null],
    ['java', 'io.jsonwebtoken:jjwt-api', null],
    ['java', 'com.auth0:java-jwt', null],
    ['csharp', 'System.IdentityModel.Tokens.Jwt', '8.19.0'],
    ['py', 'PyJWT', null],
  ];
  it.each(rows)('%s %s is listed with an upstream source (pqc_min_version %s)', (eco, pkg, min) => {
    const e = pqcEntries().find((x) => x.ecosystem === eco && x.package === pkg);
    expect(e).toBeTruthy();
    expect(e!.source_url).toMatch(/^https:\/\//);
    expect(e!.pqc_min_version).toBe(min);
  });
  it('resolves them: listed-without-PQC is none (not unknown), x/crypto upgrade-required below v0.39.0', () => {
    expect(resolvePqc('py', 'PyJWT', '2.6.0').pqc_path).toBe('none');
    expect(resolvePqc('java', 'com.auth0:java-jwt', '4.4.0').pqc_path).toBe('none');
    expect(resolvePqc('go', 'golang.org/x/crypto', 'v0.31.0').pqc_path).toBe('upgrade-required');
    expect(resolvePqc('go', 'golang.org/x/crypto', 'v0.40.0').pqc_path).toBe('ready');
  });
});

describe('pqc resolution is offline and never optimistic', () => {
  it('ready / upgrade-required / none / unknown', () => {
    expect(resolvePqc('java', 'org.bouncycastle:bcprov-jdk18on', '1.80').pqc_path).toBe('ready');
    const old = resolvePqc('maven', 'org.bouncycastle:bcprov-jdk18on', '1.76');
    expect(old.pqc_path).toBe('upgrade-required');
    expect(old.pqc_min_version).toBe('1.79');
    expect(resolvePqc('js', 'jsonwebtoken', '9.0.2').pqc_path).toBe('none');
    expect(resolvePqc('js', 'some-unlisted-crypto', '1.0.0').pqc_path).toBe('unknown');
    // listed library with no resolved version is unknown, not ready
    expect(resolvePqc('py', 'cryptography', null).pqc_path).toBe('unknown');
  });
});

describe('pqc snapshot joins the score fingerprint', () => {
  it('only the PQC snapshot changing yields a different fingerprint', () => {
    const versions = snapshotVersions();
    expect(versions['pqc-snapshot']).toBe(PQC_SNAPSHOT_VERSION);
    const fp = (snapshotVersions: Record<string, string>) => computeScoreFingerprint({
      facts: [], rubricVersion: 'docs/rubric@tranche-a', engineVersion: '1.0.0', engineSha7: 'abc1234',
      strict: true, indicatorSet: ['SEC-13'], archetype: 'service', snapshotVersions,
    });
    expect(fp(versions)).toBe(fp({ ...versions }));
    expect(fp(versions)).not.toBe(fp({ ...versions, 'pqc-snapshot': `${versions['pqc-snapshot']}x` }));
  });
});
