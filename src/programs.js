// Well-known Solana program ids (identical on mainnet-beta and devnet for these core programs).
export const PROGRAMS = Object.freeze({
  SYSTEM: "11111111111111111111111111111111",
  TOKEN: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  TOKEN_2022: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  ASSOCIATED_TOKEN: "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  COMPUTE_BUDGET: "ComputeBudget111111111111111111111111111111",
  MEMO: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
  MEMO_V1: "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
  BPF_LOADER_UPGRADEABLE: "BPFLoaderUpgradeab1e11111111111111111111111",
  STAKE: "Stake11111111111111111111111111111111111111",
  ADDRESS_LOOKUP_TABLE: "AddressLookupTab1e1111111111111111111111111",
  JUPITER_V6: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
});

export const PROGRAM_NAMES = Object.freeze(Object.fromEntries(Object.entries(PROGRAMS).map(([k, v]) => [v, k])));

/** Programs whose instructions this package fully decodes (no opaque CPI surface). */
export const TRANSPARENT_PROGRAMS = new Set([
  PROGRAMS.SYSTEM, PROGRAMS.TOKEN, PROGRAMS.TOKEN_2022, PROGRAMS.COMPUTE_BUDGET, PROGRAMS.MEMO, PROGRAMS.MEMO_V1,
]);

/** Programs that cannot move funds or change authorities and are always allowed. */
export const ALWAYS_ALLOWED = new Set([PROGRAMS.COMPUTE_BUDGET]);

export const TOKEN_MINTS = Object.freeze({
  USDC: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  USDT: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
});
