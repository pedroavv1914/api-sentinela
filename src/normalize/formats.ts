export type Formato =
  | 'uuid'
  | 'iso8601'
  | 'epoch_s'
  | 'epoch_ms'
  | 'email'
  | 'url'
  | 'numerico_string';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ISO = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const NUMERICO = /^-?\d+(\.\d+)?$/;

// Faixas plausíveis: 2001-09-09 até 2100. Fora disso, é número comum.
const EPOCH_S_MIN = 1_000_000_000;
const EPOCH_S_MAX = 4_102_444_800;
const EPOCH_MS_MIN = EPOCH_S_MIN * 1000;
const EPOCH_MS_MAX = EPOCH_S_MAX * 1000;

export function detectFormat(valor: string | number): Formato | undefined {
  if (typeof valor === 'number') {
    if (!Number.isInteger(valor)) return undefined;
    if (valor >= EPOCH_MS_MIN && valor <= EPOCH_MS_MAX) return 'epoch_ms';
    if (valor >= EPOCH_S_MIN && valor <= EPOCH_S_MAX) return 'epoch_s';
    return undefined;
  }

  if (UUID.test(valor)) return 'uuid';
  if (ISO.test(valor)) return 'iso8601';
  if (EMAIL.test(valor)) return 'email';
  if (valor.startsWith('http://') || valor.startsWith('https://')) {
    try {
      new URL(valor);
      return 'url';
    } catch {
      /* segue */
    }
  }
  if (NUMERICO.test(valor)) return 'numerico_string';
  return undefined;
}
