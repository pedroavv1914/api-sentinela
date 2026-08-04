export type CollectorErrorCode =
  | 'bloqueado'
  | 'timeout'
  | 'rede'
  | 'muito_grande'
  | 'url_invalida';

/**
 * Mensagem única exposta ao usuário. Diferenciar "bloqueado" de "timeout" de
 * "conexão recusada" permite mapear rede interna pela diferença de resposta.
 */
export const MENSAGEM_PUBLICA = 'não foi possível acessar o destino';

export class CollectorError extends Error {
  readonly code: CollectorErrorCode;
  readonly detalheInterno: string;

  constructor(code: CollectorErrorCode, detalheInterno: string) {
    super(MENSAGEM_PUBLICA);
    this.name = 'CollectorError';
    this.code = code;
    this.detalheInterno = detalheInterno;
  }
}
