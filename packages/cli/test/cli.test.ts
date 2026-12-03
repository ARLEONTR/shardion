import { describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  runLocalCeremonySimulation,
  sealSecretWithShares,
  openSecretWithShares,
  generateQuorumTotp,
} from '../src/index.js';

describe('@cofferguard/cli end-to-end commands', () => {
  it('runs a (2, 3) ceremony, seals & opens a break-glass secret, and generates Quorum TOTP', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'cg-cli-test-'));
    try {
      const sim = await runLocalCeremonySimulation({
        cofferId: 'coffer-cli-01',
        threshold: 2,
        participants: ['founder1', 'founder2', 'cto'],
        passphrase: 'cli-ceremony-pass',
        outDir: dir,
        kdfIterations: 1000,
      });

      const blobPath = join(dir, 'secret.blob.json');
      sealSecretWithShares({
        sharePaths: [sim.sharePaths.founder1, sim.sharePaths.founder2],
        plaintext: 'ROOT_RECOVERY_KEY=arleon-2026',
        outBlobPath: blobPath,
      });

      const opened = openSecretWithShares({
        sharePaths: [sim.sharePaths.founder2, sim.sharePaths.cto],
        blobPath,
      });
      expect(opened).toBe('ROOT_RECOVERY_KEY=arleon-2026');

      const totpBlobPath = join(dir, 'totp.blob.json');
      sealSecretWithShares({
        sharePaths: [sim.sharePaths.founder1, sim.sharePaths.cto],
        plaintext:
          'otpauth://totp/Stripe:treasury@arleon.com.tr?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Stripe',
        outBlobPath: totpBlobPath,
      });

      const totp = generateQuorumTotp({
        sharePaths: [sim.sharePaths.founder1, sim.sharePaths.founder2],
        blobPath: totpBlobPath,
        timestampMs: 59_000,
      });
      expect(totp.issuer).toBe('Stripe');
      expect(totp.code).toBe('287082');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
