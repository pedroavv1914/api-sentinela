import { createHash } from 'node:crypto';
import { detectFormat, type Formato } from './formats.js';

export type Tipo = 'string' | 'number' | 'boolean' | 'null' | 'object' | 'array' | 'mixed';

export interface FieldShape {
  tipo: Tipo;
  formato?: Formato;
  cardinalidade?: number;
}

export type Shape = Record<string, FieldShape>;

export function parseBodySeguro(texto: string | null): unknown {
  if (texto === null || texto.length === 0) return undefined;
  try {
    return JSON.parse(texto);
  } catch {
    return undefined;
  }
}

export function normalizeShape(body: unknown): Shape {
  const shape: Shape = {};
  percorrer(body, '', shape);
  return shape;
}

function percorrer(valor: unknown, prefixo: string, shape: Shape): void {
  if (Array.isArray(valor)) {
    fundir(shape, `${prefixo}[]`, { tipo: 'array', cardinalidade: valor.length });
    for (const item of valor) percorrer(item, `${prefixo}[]`, shape);
    return;
  }

  if (valor !== null && typeof valor === 'object') {
    if (prefixo !== '' && !prefixo.endsWith('[]')) {
      fundir(shape, prefixo, { tipo: 'object' });
    }
    for (const [chave, filho] of Object.entries(valor as Record<string, unknown>)) {
      const caminho = prefixo === '' ? chave : `${prefixo}.${chave}`;
      percorrer(filho, caminho, shape);
    }
    return;
  }

  if (prefixo === '') return;
  fundir(shape, prefixo, folha(valor));
}

function folha(valor: unknown): FieldShape {
  if (valor === null) return { tipo: 'null' };
  if (typeof valor === 'boolean') return { tipo: 'boolean' };
  if (typeof valor === 'number') {
    const formato = detectFormat(valor);
    return formato ? { tipo: 'number', formato } : { tipo: 'number' };
  }
  if (typeof valor === 'string') {
    const formato = detectFormat(valor);
    return formato ? { tipo: 'string', formato } : { tipo: 'string' };
  }
  return { tipo: 'mixed' };
}

/** Mescla ocorrências do mesmo caminho — relevante para elementos de array. */
function fundir(shape: Shape, caminho: string, novo: FieldShape): void {
  const atual = shape[caminho];
  if (!atual) {
    shape[caminho] = novo;
    return;
  }
  if (atual.tipo === 'array' && novo.tipo === 'array') {
    shape[caminho] = {
      tipo: 'array',
      cardinalidade: Math.max(atual.cardinalidade ?? 0, novo.cardinalidade ?? 0),
    };
    return;
  }
  if (atual.tipo !== novo.tipo) {
    shape[caminho] = { tipo: 'mixed' };
    return;
  }
  if (atual.formato !== novo.formato) {
    shape[caminho] = { tipo: atual.tipo };
  }
}

/**
 * Hash estável da estrutura. Cardinalidade fica FORA do hash — o tamanho do
 * array varia legitimamente entre respostas e é avaliado pelo detector, não aqui.
 */
export function shapeHash(shape: Shape): string {
  const linhas = Object.keys(shape)
    .sort()
    .map((caminho) => {
      const campo = shape[caminho]!;
      return `${caminho}:${campo.tipo}:${campo.formato ?? '-'}`;
    });
  return createHash('sha256').update(linhas.join('\n')).digest('hex');
}
