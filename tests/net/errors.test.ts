import { describe, expect, it } from 'vitest';
import { CollectorError, MENSAGEM_PUBLICA, type CollectorErrorCode } from '../../src/net/errors.js';

const CODIGOS: CollectorErrorCode[] = ['bloqueado', 'timeout', 'rede', 'muito_grande', 'url_invalida'];

describe('CollectorError', () => {
  it('usa a mesma mensagem pública para todos os códigos', () => {
    const mensagens = CODIGOS.map((c) => new CollectorError(c, 'detalhe interno qualquer').message);
    expect(new Set(mensagens).size).toBe(1);
    expect(mensagens[0]).toBe(MENSAGEM_PUBLICA);
  });

  it('fixa o texto exato da mensagem pública', () => {
    expect(MENSAGEM_PUBLICA).toBe('não foi possível acessar o destino');
  });

  it('preserva o detalhe interno separado da mensagem pública', () => {
    const erro = new CollectorError('bloqueado', 'IP 10.0.0.1 fora da faixa permitida');
    expect(erro.detalheInterno).toContain('10.0.0.1');
    expect(erro.message).not.toContain('10.0.0.1');
  });

  it('não expõe o detalhe interno na serialização padrão', () => {
    const erro = new CollectorError('rede', 'ECONNREFUSED em 192.168.0.5:443');
    expect(JSON.stringify({ erro: erro.message })).not.toContain('192.168');
    // O erro inteiro, e não só a mensagem: é assim que um logger estruturado
    // ou um handler de erro de API o serializa.
    expect(JSON.stringify(erro)).not.toContain('192.168');
    expect(JSON.stringify({ erro })).not.toContain('192.168');
    expect(JSON.stringify([erro])).not.toContain('192.168');
  });

  it('mantém o detalhe interno acessível a quem lê o campo de propósito', () => {
    const erro = new CollectorError('rede', 'ECONNREFUSED em 192.168.0.5:443');
    expect(erro.detalheInterno).toBe('ECONNREFUSED em 192.168.0.5:443');
    expect(erro.code).toBe('rede');
  });
});
