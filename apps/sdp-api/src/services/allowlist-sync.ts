import { assertValidAddress } from "@sdp/solana/address";
import type { TokenAllowlistEntry } from "@sdp/types";
import { getDb } from "@/db";
import { createMosaicService } from "@/services/issuance/mosaic";
import { createOrgSigner } from "@/services/solana";
import { TokenService } from "@/services/token.service";
import type { Env } from "@/types/env";

/**
 * On-chain add for an allowlist row that is durably recorded as `pending`. Mirrors the
 * issuance route handler (`routes/issuance/handlers/allowlist.ts`), but takes `env`
 * rather than a Hono `Context` so the context-less workflow cron action can share it.
 *
 * A failed or timed-out submission can still land on-chain, so an ambiguous failure must
 * never delete or revoke the DB record. The row stays `pending` and a retry reconciles
 * it. Only confirmed on-chain membership promotes it to `active`.
 */
export async function syncNewAllowlistEntryOnChain(opts: {
  env: Env;
  organizationId: string;
  projectId: string;
  signingWalletId: string | null | undefined;
  tokenService: TokenService;
  entryId: string;
  list: ReturnType<typeof assertValidAddress>;
  wallet: ReturnType<typeof assertValidAddress>;
}): Promise<TokenAllowlistEntry> {
  const signer = await createOrgSigner(
    opts.env,
    opts.organizationId,
    opts.projectId,
    opts.signingWalletId ?? undefined
  );
  const mosaic = createMosaicService(opts.env, signer, "sponsored");

  try {
    await mosaic.addToList({ list: opts.list, wallet: opts.wallet });
  } catch (error) {
    if (!(await mosaic.isWalletOnList(opts.list, opts.wallet))) {
      throw error;
    }
  }

  return opts.tokenService.activateAllowlistEntry(opts.entryId);
}

export type AllowlistSyncStatus = "added" | "already_present" | "failed";

export interface AllowlistSyncResult {
  status: AllowlistSyncStatus;
  entryId?: string;
  error?: string;
}

/**
 * Headless "add a wallet to a token's allowlist" — resolve the token, insert the
 * DB row, then sync on-chain with rollback. Used by the workflow allowlist action
 * (no HTTP context). Returns a result instead of throwing; treats an already-present
 * wallet as SUCCESS so a manual retry after a partial success converges.
 */
export async function addAndSyncAllowlistEntry(input: {
  env: Env;
  organizationId: string;
  projectId: string;
  tokenId: string;
  walletAddress: string;
  label?: string | null;
  addedBy: string;
}): Promise<AllowlistSyncResult> {
  const tokenService = new TokenService(getDb(input.env));
  const token = await tokenService.getToken({
    tokenId: input.tokenId,
    organizationId: input.organizationId,
    projectId: input.projectId,
  });
  if (!token) {
    return { status: "failed", error: "TOKEN_NOT_FOUND" };
  }

  try {
    const { entry } = await tokenService.addAllowlistEntry({
      tokenId: input.tokenId,
      address: input.walletAddress,
      addedBy: input.addedBy,
      label: input.label ?? undefined,
      initialStatus: token.ablListAddress ? "pending" : "active",
    });

    if (token.ablListAddress) {
      const list = assertValidAddress(token.ablListAddress, "ablListAddress");
      const wallet = assertValidAddress(input.walletAddress, "address");
      const activated = await syncNewAllowlistEntryOnChain({
        env: input.env,
        organizationId: input.organizationId,
        projectId: input.projectId,
        signingWalletId: token.signingWalletId,
        tokenService,
        entryId: entry.id,
        list,
        wallet,
      });
      return { status: "added", entryId: activated.id };
    }

    return { status: "added", entryId: entry.id };
  } catch (error) {
    // Idempotent: an already-listed wallet is a converged success, not a failure — but
    // only once the chain agrees. A DB row alone (e.g. one written before the token had a
    // control list) does not prove membership, so confirm and repair on-chain first.
    if (error instanceof Error && error.message === "ADDRESS_ALREADY_ALLOWLISTED") {
      try {
        if (token.ablListAddress) {
          const signer = await createOrgSigner(
            input.env,
            input.organizationId,
            input.projectId,
            token.signingWalletId ?? undefined
          );
          const mosaic = createMosaicService(input.env, signer, "sponsored");
          const list = assertValidAddress(token.ablListAddress, "ablListAddress");
          const wallet = assertValidAddress(input.walletAddress, "address");
          if (!(await mosaic.isWalletOnList(list, wallet))) {
            await mosaic.addToList({ list, wallet });
          }
        }
        return { status: "already_present" };
      } catch (syncError) {
        return {
          status: "failed",
          error: syncError instanceof Error ? syncError.message : String(syncError),
        };
      }
    }
    return { status: "failed", error: error instanceof Error ? error.message : String(error) };
  }
}

/**
 * On-chain removal counterpart to `syncNewAllowlistEntryOnChain`, env-based. Idempotent:
 * if `removeFromList` errors but the wallet is already off the list, the removal has
 * converged and we return cleanly rather than surfacing a spurious failure.
 */
async function removeAllowlistEntryOnChain(opts: {
  env: Env;
  organizationId: string;
  projectId: string;
  signingWalletId: string | null | undefined;
  list: ReturnType<typeof assertValidAddress>;
  wallet: ReturnType<typeof assertValidAddress>;
}): Promise<void> {
  const signer = await createOrgSigner(
    opts.env,
    opts.organizationId,
    opts.projectId,
    opts.signingWalletId ?? undefined
  );
  const mosaic = createMosaicService(opts.env, signer, "sponsored");

  try {
    await mosaic.removeFromList({ list: opts.list, wallet: opts.wallet });
  } catch (error) {
    if (!(await mosaic.isWalletOnList(opts.list, opts.wallet))) {
      return;
    }
    throw error;
  }
}

export type AllowlistRemoveStatus = "removed" | "already_absent" | "failed";

export interface AllowlistRemoveResult {
  status: AllowlistRemoveStatus;
  error?: string;
}

/**
 * Headless "remove a wallet from a token's allowlist" — the counterpart to
 * `addAndSyncAllowlistEntry`, used by the workflow `allowlist_remove` action. Removes
 * on-chain first (idempotent-tolerant), then revokes the DB row. A wallet with no active
 * entry is treated as SUCCESS (`already_absent`) so a manual retry converges.
 */
export async function removeAndSyncAllowlistEntry(input: {
  env: Env;
  organizationId: string;
  projectId: string;
  tokenId: string;
  walletAddress: string;
}): Promise<AllowlistRemoveResult> {
  const tokenService = new TokenService(getDb(input.env));
  const token = await tokenService.getToken({
    tokenId: input.tokenId,
    organizationId: input.organizationId,
    projectId: input.projectId,
  });
  if (!token) {
    return { status: "failed", error: "TOKEN_NOT_FOUND" };
  }

  try {
    if (token.ablListAddress) {
      await removeAllowlistEntryOnChain({
        env: input.env,
        organizationId: input.organizationId,
        projectId: input.projectId,
        signingWalletId: token.signingWalletId,
        list: assertValidAddress(token.ablListAddress, "ablListAddress"),
        wallet: assertValidAddress(input.walletAddress, "address"),
      });
    }

    const entryId = await tokenService.getActiveAllowlistEntryIdByAddress(
      input.tokenId,
      input.walletAddress
    );
    if (entryId) {
      await tokenService.revokeAllowlistEntry(entryId);
      return { status: "removed" };
    }
    return { status: "already_absent" };
  } catch (error) {
    return { status: "failed", error: error instanceof Error ? error.message : String(error) };
  }
}
