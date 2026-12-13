export function isPrivateKey(v: unknown): boolean;
export function normalizeKey(v: string): string;
export function shortAddr(a: string, n?: number): string;
export function isAddress(a: unknown): boolean;
export function keccak256(input: string | Buffer): string;
export function checksum(a: string): string;
export function chainName(id: number): string;
export function toWei(eth: number, d?: number): bigint;
