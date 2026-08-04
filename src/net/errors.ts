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

  /**
   * `detalheInterno` é propriedade própria enumerável, então sem isto um
   * `JSON.stringify(erro)` em logger estruturado ou handler de erro de API
   * despejaria hostname, IP interno e o que mais o detalhe carregar.
   * A serialização carrega apenas o que já é público.
   */
  toJSON(): { code: CollectorErrorCode; message: string } {
    return { code: this.code, message: this.message };
  }
}
