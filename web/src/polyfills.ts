// web3.js / anchor oczekuja globalnego Buffer (jak w Node). Importowane jako PIERWSZE
// w main.tsx — importy ES wykonuja sie przed kodem modulu, ktory je importuje.
import { Buffer } from "buffer";
(globalThis as any).Buffer ??= Buffer;
