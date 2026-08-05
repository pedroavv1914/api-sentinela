# Sentinela — Coletor e Fundação de Segurança — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construir o coletor do Sentinela — o componente que faz requisições a APIs de terceiros com defesa completa contra SSRF, normaliza a resposta em shape sem valores, e persiste observações no Postgres.

**Architecture:** Node 22 + TypeScript estrito. O coletor é um processo isolado que lê endpoints devidos do Postgres, executa a requisição através de uma camada de rede endurecida (`safeFetch`), normaliza o corpo em estrutura sem valores, e grava em `observations`. Nenhum LLM neste plano. Toda a rede passa por um único ponto (`safeFetch`) — não existe `fetch` nativo em lugar nenhum do código de produção.

**Tech Stack:** Node 22, TypeScript 5.6 (strict), Vitest, `ipaddr.js`, `postgres` (cliente Postgres), Supabase (Postgres 16), Docker.

## Global Constraints

- TypeScript com `strict: true`. Nenhum `any` no código de produção.
- **Somente `GET` e `HEAD`.** Nenhum outro método é implementado.
- **Somente `https:`** em produção. A lista de protocolos é configuração injetada; o default é `['https:']`.
- Timeout de conexão **5000 ms**, timeout total **15000 ms**.
- Teto de corpo de resposta: **2 MB** (2_097_152 bytes), com corte no meio do stream.
- Máximo de **3 redirecionamentos**, cada salto revalidado do zero.
- Validação de destino acontece **em toda requisição**, nunca só no cadastro.
- A conexão é feita no **IP resolvido e validado**, com o hostname apenas em `Host` e SNI.
- **Toda** falha de destino chega ao usuário com a mensagem idêntica: `não foi possível acessar o destino`.
- Credencial de terceiro **nunca** entra em log, em mensagem de erro ou em retorno de API.
- Corpo de resposta **nunca** é persistido bruto — apenas o shape sem valores.
- Test-first obrigatório: teste falhando antes de qualquer implementação.
- Commits pequenos, um por tarefa no mínimo.

---

## Escopo deste plano

Este é o **Plano 1 de 4**. A spec cobre quatro subsistemas com fronteiras limpas; cada um vira um plano próprio e cada um entrega software funcionando sozinho.

| Plano | Subsistema | Entrega isolada |
|---|---|---|
| **1 (este)** | Coletor + segurança de rede + normalização | Observa uma API real e grava observações |
| 2 | Detector + perfil aprendido | Emite desvios a partir das observações |
| 3 | Agente Hermes | Investiga desvios e escreve laudos |
| 4 | Painel Next.js + alertas | Interface e notificação |

Fora deste plano: detector, perfil, agente, painel, alertas.

---

## Estrutura de arquivos

```
sentinela/
├── package.json
├── tsconfig.json
├── vitest.config.ts
├── migrations/
│   └── 001_coletor.sql          # tabelas apis, api_credentials, endpoints, observations + RLS
└── src/
    ├── net/
    │   ├── ip-classifier.ts     # classificação de IP — única fonte de verdade sobre "endereço permitido"
    │   ├── errors.ts            # CollectorError + mensagem pública única
    │   ├── guarded-lookup.ts    # lookup de DNS que só devolve IP público
    │   └── safe-fetch.ts        # requisição endurecida: pin de IP, timeouts, teto de bytes, redirect manual
    ├── normalize/
    │   ├── formats.ts           # detecção de formato de valor
    │   └── shape.ts             # normalização do corpo em shape sem valores + hash
    ├── db/
    │   ├── client.ts            # conexão Postgres
    │   └── types.ts             # tipos das linhas
    ├── secrets/
    │   └── crypto.ts            # AES-256-GCM para credenciais de terceiro
    └── collector/
        ├── rate-limiter.ts      # teto por host de destino
        ├── verify-domain.ts     # prova de propriedade do domínio
        ├── collect.ts           # orquestração de uma coleta
        └── runner.ts            # laço que seleciona endpoints devidos
```

Cada arquivo tem uma responsabilidade. `ip-classifier.ts` é o único lugar que decide se um endereço é permitido — se essa regra aparecer duplicada em outro arquivo, é bug.

---

### Task 1: Scaffold + classificador de IP

**Files:**
- Create: `package.json`, `tsconfig.json`, `vitest.config.ts`
- Create: `src/net/ip-classifier.ts`
- Test: `tests/net/ip-classifier.test.ts`

**Interfaces:**
- Consumes: nada
- Produces: `classifyIp(ip: string): IpClass` onde `IpClass = 'publico' | 'bloqueado' | 'invalido'`; `isPublicIp(ip: string): boolean`

- [ ] **Step 1: Criar o scaffold**

`package.json`:
```json
{
  "name": "sentinela",
  "private": true,
  "type": "module",
  "engines": { "node": ">=22" },
  "scripts": {
    "test": "vitest run",
    "test:watch": "vitest",
    "typecheck": "tsc --noEmit"
  },
  "dependencies": {
    "ipaddr.js": "^2.2.0",
    "postgres": "^3.4.4"
  },
  "devDependencies": {
    "@types/node": "^22.7.0",
    "typescript": "^5.6.0",
    "vitest": "^2.1.0"
  }
}
```

`tsconfig.json`:
```json
{
  "compilerOptions": {
    "target": "ES2023",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "outDir": "dist",
    "types": ["node"]
  },
  "include": ["src", "tests"]
}
```

`vitest.config.ts`:
```ts
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 20_000,
  },
});
```

Rodar: `npm install`

- [ ] **Step 2: Escrever o teste falhando**

`tests/net/ip-classifier.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { classifyIp, isPublicIp } from '../../src/net/ip-classifier.js';

describe('classifyIp', () => {
  it('aceita endereços públicos', () => {
    expect(classifyIp('8.8.8.8')).toBe('publico');
    expect(classifyIp('2001:4860:4860::8888')).toBe('publico');
  });

  it.each([
    ['loopback v4', '127.0.0.1'],
    ['loopback v6', '::1'],
    ['privado 10/8', '10.0.0.1'],
    ['privado 172.16/12', '172.16.0.1'],
    ['privado 192.168/16', '192.168.1.1'],
    ['metadados de nuvem', '169.254.169.254'],
    ['link-local v6', 'fe80::1'],
    ['unique local v6', 'fc00::1'],
    ['CGNAT', '100.64.0.1'],
    ['multicast', '224.0.0.1'],
    ['broadcast', '255.255.255.255'],
    ['não especificado', '0.0.0.0'],
    ['ipv4 mapeado em ipv6', '::ffff:127.0.0.1'],
    ['ipv4 mapeado privado', '::ffff:10.0.0.1'],
  ])('bloqueia %s', (_nome, ip) => {
    expect(classifyIp(ip)).toBe('bloqueado');
    expect(isPublicIp(ip)).toBe(false);
  });

  it('marca entrada inválida como invalido', () => {
    expect(classifyIp('não-é-ip')).toBe('invalido');
    expect(classifyIp('')).toBe('invalido');
  });

  it('aceita ipv4 público mapeado em ipv6', () => {
    expect(classifyIp('::ffff:8.8.8.8')).toBe('publico');
  });
});
```

- [ ] **Step 3: Rodar e confirmar que falha**

Run: `npx vitest run tests/net/ip-classifier.test.ts`
Expected: FAIL — `Failed to resolve import "../../src/net/ip-classifier.js"`

- [ ] **Step 4: Implementar**

`src/net/ip-classifier.ts`:
```ts
import ipaddr from 'ipaddr.js';

export type IpClass = 'publico' | 'bloqueado' | 'invalido';

/**
 * Única fonte de verdade sobre "este endereço pode ser acessado".
 * Só 'unicast' é permitido — qualquer outra faixa da classificação do ipaddr.js
 * (privada, loopback, link-local, CGNAT, multicast, reservada) é bloqueada.
 */
export function classifyIp(ip: string): IpClass {
  if (!ipaddr.isValid(ip)) return 'invalido';

  const addr = ipaddr.parse(ip);

  if (addr.kind() === 'ipv6') {
    const v6 = addr as ipaddr.IPv6;
    if (v6.isIPv4MappedAddress()) {
      return classifyIp(v6.toIPv4Address().toString());
    }
  }

  return addr.range() === 'unicast' ? 'publico' : 'bloqueado';
}

export function isPublicIp(ip: string): boolean {
  return classifyIp(ip) === 'publico';
}
```

- [ ] **Step 5: Rodar e confirmar que passa**

Run: `npx vitest run tests/net/ip-classifier.test.ts`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add package.json tsconfig.json vitest.config.ts src/net/ip-classifier.ts tests/net/ip-classifier.test.ts
git commit -m "feat(net): classificador de IP com bloqueio de faixas internas"
```

---

### Task 2: Erro padronizado

**Files:**
- Create: `src/net/errors.ts`
- Test: `tests/net/errors.test.ts`

**Interfaces:**
- Consumes: nada
- Produces: `CollectorError` (classe) com `code: CollectorErrorCode` e `detalheInterno: string`; constante `MENSAGEM_PUBLICA`; tipo `CollectorErrorCode = 'bloqueado' | 'timeout' | 'rede' | 'muito_grande' | 'url_invalida'`; método `toJSON(): { code: CollectorErrorCode; message: string }` (ver emenda)

> **EMENDA (2026-08-04) — `toJSON()` e teste de serialização: implementado**
>
> Revisão pós-implementação encontrou que o teste `não expõe o detalhe interno na
> serialização padrão` não exercia o que o nome afirma: ele serializava
> `erro.message`, repetindo a asserção do teste anterior. Nada no arquivo tocava
> a serialização do erro.
>
> **Medido antes de corrigir:** `super(message)` deixa `message` e `stack`
> não-enumeráveis, mas `this.detalheInterno = ...` cria propriedade **própria e
> enumerável**. O resultado real:
>
> ```
> JSON.stringify(erro) = {"code":"rede","detalheInterno":"ECONNREFUSED em 192.168.0.5:443","name":"CollectorError"}
> Object.keys(erro)    = ['code', 'detalheInterno', 'name']
> ```
>
> Ou seja, qualquer `JSON.stringify(err)` em logger estruturado ou handler de
> erro de API despeja o detalhe interno inteiro — e a partir da Task 3 esse
> detalhe carrega hostname, IPs vistos no DNS e mensagem de resolução. Colide
> direto com a regra "credencial de terceiro nunca em log, mensagem de erro ou
> retorno de API".
>
> Correção aplicada: `toJSON()` explícito na classe, devolvendo apenas `code` e
> `message`. Escolhido em vez de `Object.defineProperty(..., enumerable: false)`
> porque declara a intenção no tipo em vez de depender de sutileza de
> enumerabilidade, e mantém `detalheInterno` legível para quem acessa o campo de
> propósito. O teste passou a serializar o erro inteiro (`JSON.stringify(erro)`,
> `{ erro }` e `[erro]`), e uma asserção nova fixa o texto literal de
> `MENSAGEM_PUBLICA` — antes nenhuma asserção o fixava, e trocar a constante
> mantinha a suíte verde.

- [ ] **Step 1: Escrever o teste falhando**

`tests/net/errors.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { CollectorError, MENSAGEM_PUBLICA, type CollectorErrorCode } from '../../src/net/errors.js';

const CODIGOS: CollectorErrorCode[] = ['bloqueado', 'timeout', 'rede', 'muito_grande', 'url_invalida'];

describe('CollectorError', () => {
  it('usa a mesma mensagem pública para todos os códigos', () => {
    const mensagens = CODIGOS.map((c) => new CollectorError(c, 'detalhe interno qualquer').message);
    expect(new Set(mensagens).size).toBe(1);
    expect(mensagens[0]).toBe(MENSAGEM_PUBLICA);
  });

  it('preserva o detalhe interno separado da mensagem pública', () => {
    const erro = new CollectorError('bloqueado', 'IP 10.0.0.1 fora da faixa permitida');
    expect(erro.detalheInterno).toContain('10.0.0.1');
    expect(erro.message).not.toContain('10.0.0.1');
  });

  it('não expõe o detalhe interno na serialização padrão', () => {
    const erro = new CollectorError('rede', 'ECONNREFUSED em 192.168.0.5:443');
    expect(JSON.stringify({ erro: erro.message })).not.toContain('192.168');
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/net/errors.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/net/errors.ts`:
```ts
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
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/net/errors.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/net/errors.ts tests/net/errors.test.ts
git commit -m "feat(net): erro de coleta com mensagem pública padronizada"
```

---

### Task 3: Lookup de DNS protegido

**Files:**
- Create: `src/net/guarded-lookup.ts`
- Test: `tests/net/guarded-lookup.test.ts`

**Interfaces:**
- Consumes: `isPublicIp` (Task 1), `CollectorError` (Task 2)
- Produces: `createGuardedLookup(resolver?: DnsResolver): LookupFunction`; tipo `DnsResolver = (hostname: string, cb: (err: NodeJS.ErrnoException | null, addrs: Array<{ address: string; family: number }>) => void) => void`

- [ ] **Step 1: Escrever o teste falhando**

`tests/net/guarded-lookup.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { createGuardedLookup, type DnsResolver } from '../../src/net/guarded-lookup.js';
import { CollectorError, MENSAGEM_PUBLICA } from '../../src/net/errors.js';

function resolverFalso(addrs: Array<{ address: string; family: number }>): DnsResolver {
  return (_hostname, cb) => cb(null, addrs);
}

describe('createGuardedLookup', () => {
  it('devolve o primeiro endereço público', async () => {
    const lookup = createGuardedLookup(resolverFalso([{ address: '8.8.8.8', family: 4 }]));
    const resultado = await new Promise<string>((resolve, reject) => {
      lookup('exemplo.com', {}, (err, address) => (err ? reject(err) : resolve(String(address))));
    });
    expect(resultado).toBe('8.8.8.8');
  });

  it('descarta endereços internos e usa o público restante', async () => {
    const lookup = createGuardedLookup(
      resolverFalso([
        { address: '127.0.0.1', family: 4 },
        { address: '1.1.1.1', family: 4 },
      ]),
    );
    const resultado = await new Promise<string>((resolve, reject) => {
      lookup('exemplo.com', {}, (err, address) => (err ? reject(err) : resolve(String(address))));
    });
    expect(resultado).toBe('1.1.1.1');
  });

  it('falha com CollectorError bloqueado quando só há endereço interno', async () => {
    const lookup = createGuardedLookup(resolverFalso([{ address: '169.254.169.254', family: 4 }]));
    const erro = await new Promise<Error>((resolve) => {
      lookup('metadata.interno', {}, (err) => resolve(err as Error));
    });
    expect(erro).toBeInstanceOf(CollectorError);
    expect((erro as CollectorError).code).toBe('bloqueado');
    expect(erro.message).toBe(MENSAGEM_PUBLICA);
  });

  it('propaga falha de resolução como CollectorError rede', async () => {
    const lookup = createGuardedLookup((_h, cb) => cb(new Error('ENOTFOUND'), []));
    const erro = await new Promise<Error>((resolve) => {
      lookup('nao-existe.invalid', {}, (err) => resolve(err as Error));
    });
    expect((erro as CollectorError).code).toBe('rede');
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/net/guarded-lookup.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/net/guarded-lookup.ts`:
```ts
import dns from 'node:dns';
import type { LookupFunction } from 'node:net';
import { isPublicIp } from './ip-classifier.js';
import { CollectorError } from './errors.js';

export type DnsResolver = (
  hostname: string,
  cb: (err: NodeJS.ErrnoException | null, addrs: Array<{ address: string; family: number }>) => void,
) => void;

const resolverPadrao: DnsResolver = (hostname, cb) => {
  dns.lookup(hostname, { all: true }, (err, addrs) => cb(err, addrs ?? []));
};

/**
 * Lookup que só devolve endereço público. Usado como `lookup` do http.request,
 * o que garante que a conexão é aberta no IP validado — e não em um IP
 * resolvido de novo depois da checagem (DNS rebinding).
 */
export function createGuardedLookup(resolver: DnsResolver = resolverPadrao): LookupFunction {
  return ((hostname, _options, callback) => {
    resolver(hostname, (err, addrs) => {
      if (err) {
        callback(new CollectorError('rede', `falha de DNS para ${hostname}: ${err.message}`), '', 4);
        return;
      }
      const permitido = addrs.find((a) => isPublicIp(a.address));
      if (!permitido) {
        const vistos = addrs.map((a) => a.address).join(', ') || 'nenhum';
        callback(
          new CollectorError('bloqueado', `nenhum IP público para ${hostname}; vistos: ${vistos}`),
          '',
          4,
        );
        return;
      }
      callback(null, permitido.address, permitido.family);
    });
  }) as LookupFunction;
}
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/net/guarded-lookup.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/net/guarded-lookup.ts tests/net/guarded-lookup.test.ts
git commit -m "feat(net): lookup de DNS que só devolve endereço público"
```

---

### Task 4: safeFetch — núcleo

**Files:**
- Create: `src/net/safe-fetch.ts`
- Test: `tests/net/safe-fetch.test.ts`

**Interfaces:**
- Consumes: `createGuardedLookup` (Task 3), `CollectorError` (Task 2)
- Produces:
  - `createSafeFetch(config: SafeFetchConfig): SafeFetch`
  - `type SafeFetch = (input: SafeFetchInput) => Promise<SafeFetchResult>`
  - `interface SafeFetchInput { url: string; metodo: 'GET' | 'HEAD'; headers?: Record<string, string> }`
  - `interface SafeFetchResult { statusCode: number; latenciaMs: number; tamanhoBytes: number; headers: Record<string, string>; body: string | null; truncado: boolean }`
  - `interface SafeFetchConfig { lookup: LookupFunction; protocolosPermitidos?: string[]; timeoutConexaoMs?: number; timeoutTotalMs?: number; maxBytes?: number; maxRedirects?: number }`
  - `const HEADERS_PERSISTIDOS: readonly string[]` — o Step 3 escreve `as const`,
    então o tipo real é tupla readonly de literais, não `string[]`. Consumidor que
    precise de `.includes(umaStringQualquer)` terá de alargar o tipo no ponto de uso.

> **EMENDA (2026-08-04) — validação de hostname: EM ABERTO, não implementar ainda**
>
> Proposta original: recusar hostname numérico não canônico logo após o parse da
> URL, porque a proteção do `classifyIp` só vale para quem o chama, e a string do
> hostname vai direto para o resolver.
>
> ```ts
> const ultimoRotulo = url.hostname.split('.').pop() ?? '';
> if (/^(\d+|0x[0-9a-f]+)$/i.test(ultimoRotulo) && net.isIP(url.hostname) === 0) {
>   throw new CollectorError('url_invalida', `hostname numérico não canônico: ${url.hostname}`);
> }
> ```
>
> **Medido antes de escrever: esse check é código morto.** O parser WHATWG do
> `new URL()` tem parser de IPv4 próprio e canonicaliza o host antes de qualquer
> código nosso rodar:
>
> | entrada | `url.hostname` | `net.isIP` |
> |---|---|---|
> | `http://010.0.0.1/x` | `8.0.0.1` | 4 |
> | `http://0177.0.0.1/x` | `127.0.0.1` | 4 |
> | `http://2130706433/x` | `127.0.0.1` | 4 |
> | `http://127.1/x` | `127.0.0.1` | 4 |
> | `http://0x7f.0.0.1/x` | `127.0.0.1` | 4 |
> | `http://0x7f000001/x` | `127.0.0.1` | 4 |
> | `http://1.2.3/x` | `1.2.0.3` | 4 |
>
> `net.isIP(url.hostname) === 0` é falso em todas — a condição nunca dispara. A
> notação disfarçada já é eliminada pelo próprio `new URL()`, e o que sobra é IP
> canônico, que segue para o `lookup` e é classificado lá. A defesa real contra
> diferencial de parser é o pin de IP (ver nota de arquitetura abaixo), não um
> check de string.
>
> **Item residual, esse sim real, para a Task 3:** em literal IPv6 o
> `url.hostname` vem **com colchetes** — `new URL('http://[::1]/x').hostname` é
> `'[::1]'`, e `net.isIP('[::1]')` é `0`. Hoje isso falha fechado por acidente:
> `classifyIp('[::1]')` devolve `invalido` porque `ipaddr.isValid` rejeita os
> colchetes. O `guarded-lookup` deve remover os colchetes **de propósito** e
> classificar o endereço de dentro, para que o bloqueio seja por decisão e não
> por coincidência. Decidir na Task 3.
>
> **RESOLVIDO na Task 3 (2026-08-04).** `createGuardedLookup` normaliza o
> hostname com `semColchetes()` antes de chamar o resolver, então `'[::1]'` vira
> `'::1'`, é resolvido, é classificado por `isPublicIp` e é recusado com
> `CollectorError('bloqueado', …)`. Antes o caminho era outro: o hostname com
> colchetes ia inteiro para o `dns.lookup`, que falhava, e o erro saía como
> `'rede'` — fechado, mas pelo motivo errado e sem passar pelo classificador.
> Coberto por `bloqueia literal IPv6 entre colchetes classificando o endereço de
> dentro`, que fixa tanto o código `'bloqueado'` quanto o fato de o resolver
> receber `'::1'`. Literal IPv6 público (`[2001:4860:4860::8888]`) segue
> funcionando — a normalização não bloqueia, só entrega o endereço ao
> classificador — e isso é fixado por `aceita literal IPv6 público entre
> colchetes`. Os dois testes são necessários: teste por mutação mostrou que, só
> com o caso de bloqueio, uma implementação que remove os colchetes e recusa
> **todo** literal IPv6 passa na suíte inteira.

> **EMENDA (2026-08-04) — testes de transporte desviam da política: aplicado**
>
> Dois erros no código de teste desta task, corrigidos na implementação:
>
> 1. O teste `resolve o DNS uma única vez por requisição (sem rebinding)` envolvia
>    o resolver contador em `createGuardedLookup` e devolvia `127.0.0.1` na
>    primeira chamada. Não podia passar: `ipaddr.parse('127.0.0.1').range()` é
>    `'loopback'`, então a Task 1 classifica como bloqueado, o guarded lookup
>    recusa na primeira chamada e o teste recebia a mensagem pública em vez de
>    `200`. Passou a usar lookup cru com contador.
> 2. `((h, o, cb) => …) as never` não dá tipo contextual aos parâmetros — `never`
>    não é tipo de função. Resultado: `TS7006` nos três parâmetros e
>    `npm run typecheck` vermelho. Parâmetros passaram a ser anotados, como a
>    Task 6 já fazia.
>
> **A tensão é estrutural, não pontual, e vale para as Tasks 5 e 6.** O servidor
> de teste vive em loopback, e loopback é exatamente o que a política de produção
> bloqueia. Todo teste de integração deste projeto precisa desviar do
> classificador para alcançar o servidor local — e desvio que vira hábito
> desativa a política sem ninguém notar. A defesa é tornar o desvio visível:
> helper com nome que acusa (`lookupSemPolitica`, não `lookupCru`) e aviso no
> topo de cada arquivo de teste que usa o desvio:
>
> ```ts
> // ATENÇÃO: os lookups deste arquivo desviam da política de endereço para
> // alcançar o servidor local (loopback é bloqueado em produção). Eles testam o
> // TRANSPORTE do safeFetch, não a política. A política é testada em
> // ip-classifier.test.ts e guarded-lookup.test.ts, sempre com o lookup real.
> ```
>
> Como o lookup cru cobre só metade do mecanismo (que `safeFetch` resolve uma
> vez), foi adicionado `não reconsulta o DNS mesmo com resolver que alterna
> público→interno`, que roda o alternante através do `createGuardedLookup` real
> com endereços públicos de verdade e fixa `chamadas === 1`. A conexão para
> `8.8.8.8:porta` falha, e é isso que se quer: o IP alternado nunca é usado.
> Usa `timeoutConexaoMs: 300` para não segurar a suíte.

> **EMENDA (2026-08-04) — contrato do `lookup` no Node 22: decisão pendente**
>
> Medido em Node 22.14: `net.connect` tem `autoSelectFamily: true` por default, e
> nesse modo o Node chama o `lookup` com `{ hints: 0, all: true }` e espera
> `cb(err, arrayDeEnderecos)`. O `createGuardedLookup` da Task 3 responde na forma
> antiga, `cb(err, address, family)` — então o Node recebe `undefined` como
> endereço e a requisição morre com `TypeError: Invalid IP address: undefined`,
> mapeada para `CollectorError('rede', …)`.
>
> Consequência: `safeFetch` como escrito nesta task **só alcança URL com IP
> literal no host** — todo destino com hostname falha. Falha fechado, mas o
> coletor nunca coletaria nada. Nove dos dez testes desta task não pegaram isso
> porque suas URLs usam `127.0.0.1` literal, caso em que o lookup não é chamado.
>
> Correção proposta (aplicada localmente, aguardando decisão): agente por
> transporte com `autoSelectFamily: false`, que devolve o Node ao caminho de
> endereço único e mantém a Task 3 intacta.
>
> ```ts
> const agente =
>   url.protocol === 'https:'
>     ? new https.Agent({ autoSelectFamily: false })
>     : new http.Agent({ autoSelectFamily: false });
> ```
>
> Passar `autoSelectFamily: false` no literal de opções do `request` não é opção:
> o campo não existe em `ClientRequestArgs` e o `typecheck` quebra com `TS2769`.
> Desligar o default global com `net.setDefaultAutoSelectFamily(false)` foi
> descartado por alterar o processo inteiro. Perder Happy Eyeballs é irrelevante
> aqui — fixar **um** IP validado é justamente o objetivo do pin.
>
> **EM ABERTO, não implementar ainda — segundo item:** host em IP literal não
> passa pelo `lookup` (medido: `lookup chamado 0 vezes`), então a política de
> endereço não é aplicada a esses destinos. `safeFetch({ url:
> 'https://169.254.169.254/latest/meta-data/' })` conecta no serviço de metadados
> sem consultar o classificador. Corrigir exige validar `url.hostname` com
> `isPublicIp` quando `net.isIP()` já reconhece um IP — mais um teste nesta task.
> Fora do escopo escrito da Task 4; a Task 6 depende disso (ver nota lá).

> **EMENDA (2026-08-04) — revisão por mutação do teste desta task: aplicado**
>
> Seis mutações rodadas contra a suíte da Task 4. Três sobreviveram, ou seja,
> três asserções passavam por acidente:
>
> | mutação | antes | depois |
> |---|---|---|
> | `latenciaMs: 0` fixo | sobrevive | morta pela rota `/demora` (80ms) |
> | `method: 'GET'` sempre | sobrevive | morta pelo `req.method` registrado no servidor |
> | remover `host: url.host` | sobrevive | **segue viva — ver abaixo** |
> | remover `lookup: config.lookup` | — | morta pelo teste de Host reescrito |
> | devolver headers brutos | morta | morta |
> | `truncado: false` fixo | sobrevive | adiada para a Task 5, que a cobre |
>
> `toBeGreaterThanOrEqual(0)` é vacuoso — `Date.now() - inicio` nunca é negativo.
> E o teste de Host usava `base`, cujo host já é `127.0.0.1`: o Host esperado era
> o próprio IP, então a propriedade "hostname no `Host`, conexão no IP validado"
> não era exercida. Passou a usar `http://alvo.exemplo.com:porta` com o lookup
> fixando `127.0.0.1` — o servidor local só responde se a conexão foi para o IP
> fixado, então uma asserção prova as duas metades.
>
> **Mutação que sobrevive por identidade de comportamento, não por buraco de
> teste:** remover `host: url.host` dos headers não muda nada observável, porque
> o Node monta `Host` a partir de `options.hostname` quando `setHost` não é
> desligado — o valor default é idêntico ao explícito. Nenhum teste de caixa preta
> consegue distinguir. O header explícito fica como declaração de intenção e como
> defesa se `setHost` mudar; não há teste a escrever para ele.
>
> **Sem cobertura nesta task, por decisão:** `servername` (SNI) exige servidor
> TLS; `maxBytes`/`truncado`/`timeoutTotalMs` são cobertos pela Task 5;
> `maxRedirects` é declarado aqui e usado na Task 6.

- [ ] **Step 1: Escrever o teste falhando**

`tests/net/safe-fetch.test.ts`:
```ts
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createSafeFetch } from '../../src/net/safe-fetch.js';
import { createGuardedLookup } from '../../src/net/guarded-lookup.js';
import { CollectorError } from '../../src/net/errors.js';

let servidor: http.Server;
let base: string;

beforeAll(async () => {
  servidor = http.createServer((req, res) => {
    if (req.url === '/ok') {
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'a=b' });
      res.end(JSON.stringify({ id: 1 }));
      return;
    }
    if (req.url === '/eco-host') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ host: req.headers.host, auth: req.headers.authorization ?? null }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => servidor.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(servidor.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => servidor.close(() => r()));
});

// Em teste, permitimos http e um lookup que aceita loopback — a política de
// produção (só https, só IP público) é testada separadamente abaixo.
const lookupDeTeste = createGuardedLookup((_h, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]));
const fetchDeTeste = createSafeFetch({
  lookup: ((h, o, cb) => cb(null, '127.0.0.1', 4)) as never,
  protocolosPermitidos: ['http:'],
});

describe('safeFetch — núcleo', () => {
  it('devolve status, latência, tamanho e corpo', async () => {
    const r = await fetchDeTeste({ url: `${base}/ok`, metodo: 'GET' });
    expect(r.statusCode).toBe(200);
    expect(r.body).toBe('{"id":1}');
    expect(r.tamanhoBytes).toBe(8);
    expect(r.latenciaMs).toBeGreaterThanOrEqual(0);
    expect(r.truncado).toBe(false);
  });

  it('persiste apenas headers da allowlist', async () => {
    const r = await fetchDeTeste({ url: `${base}/ok`, metodo: 'GET' });
    expect(r.headers['content-type']).toBe('application/json');
    expect(r.headers['set-cookie']).toBeUndefined();
  });

  it('envia o hostname no header Host mesmo conectando pelo IP', async () => {
    const r = await fetchDeTeste({ url: `${base}/eco-host`, metodo: 'GET' });
    expect(JSON.parse(r.body!).host).toContain('127.0.0.1');
  });

  it('repassa headers de requisição informados', async () => {
    const r = await fetchDeTeste({
      url: `${base}/eco-host`,
      metodo: 'GET',
      headers: { Authorization: 'Bearer x' },
    });
    expect(JSON.parse(r.body!).auth).toBe('Bearer x');
  });

  it('não devolve corpo em HEAD', async () => {
    const r = await fetchDeTeste({ url: `${base}/ok`, metodo: 'HEAD' });
    expect(r.body).toBeNull();
  });

  it('recusa http quando só https é permitido', async () => {
    const f = createSafeFetch({ lookup: lookupDeTeste });
    await expect(f({ url: 'http://exemplo.com', metodo: 'GET' })).rejects.toMatchObject({
      code: 'bloqueado',
    });
  });

  it('recusa URL malformada', async () => {
    const f = createSafeFetch({ lookup: lookupDeTeste });
    await expect(f({ url: 'não é url', metodo: 'GET' })).rejects.toMatchObject({
      code: 'url_invalida',
    });
  });

  it('bloqueia destino que resolve para IP interno', async () => {
    const lookupInterno = createGuardedLookup((_h, cb) => cb(null, [{ address: '10.0.0.5', family: 4 }]));
    const f = createSafeFetch({ lookup: lookupInterno, protocolosPermitidos: ['http:'] });
    const erro = await f({ url: 'http://interno.exemplo.com/x', metodo: 'GET' }).catch((e) => e);
    expect(erro).toBeInstanceOf(CollectorError);
    expect(erro.code).toBe('bloqueado');
  });

  it('resolve o DNS uma única vez por requisição (sem rebinding)', async () => {
    let chamadas = 0;
    const lookupAlternante = createGuardedLookup((_h, cb) => {
      chamadas += 1;
      cb(null, [{ address: chamadas === 1 ? '127.0.0.1' : '10.0.0.1', family: 4 }]);
    });
    const f = createSafeFetch({ lookup: lookupAlternante, protocolosPermitidos: ['http:'] });
    const porta = (servidor.address() as AddressInfo).port;
    const r = await f({ url: `http://alvo.exemplo.com:${porta}/ok`, metodo: 'GET' });
    expect(r.statusCode).toBe(200);
    expect(chamadas).toBe(1);
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/net/safe-fetch.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/net/safe-fetch.ts`:
```ts
import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { CollectorError } from './errors.js';

export const HEADERS_PERSISTIDOS = [
  'content-type',
  'content-length',
  'cache-control',
  'strict-transport-security',
  'access-control-allow-origin',
  'x-ratelimit-limit',
  'x-ratelimit-remaining',
  'retry-after',
] as const;

export interface SafeFetchInput {
  url: string;
  metodo: 'GET' | 'HEAD';
  headers?: Record<string, string>;
}

export interface SafeFetchResult {
  statusCode: number;
  latenciaMs: number;
  tamanhoBytes: number;
  headers: Record<string, string>;
  body: string | null;
  truncado: boolean;
}

export interface SafeFetchConfig {
  lookup: LookupFunction;
  protocolosPermitidos?: string[];
  timeoutConexaoMs?: number;
  timeoutTotalMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
}

export type SafeFetch = (input: SafeFetchInput) => Promise<SafeFetchResult>;

export function createSafeFetch(config: SafeFetchConfig): SafeFetch {
  const protocolos = config.protocolosPermitidos ?? ['https:'];
  const timeoutConexaoMs = config.timeoutConexaoMs ?? 5_000;
  const timeoutTotalMs = config.timeoutTotalMs ?? 15_000;
  const maxBytes = config.maxBytes ?? 2_097_152;

  return async function safeFetch(input: SafeFetchInput): Promise<SafeFetchResult> {
    let url: URL;
    try {
      url = new URL(input.url);
    } catch {
      throw new CollectorError('url_invalida', `URL não parseável: ${input.url}`);
    }

    if (!protocolos.includes(url.protocol)) {
      throw new CollectorError('bloqueado', `protocolo ${url.protocol} não permitido`);
    }

    const transporte = url.protocol === 'https:' ? https : http;
    const inicio = Date.now();

    return await new Promise<SafeFetchResult>((resolve, reject) => {
      const req = transporte.request(
        {
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port || (url.protocol === 'https:' ? 443 : 80),
          path: `${url.pathname}${url.search}`,
          method: input.metodo,
          headers: { host: url.host, ...(input.headers ?? {}) },
          lookup: config.lookup,
          servername: url.hostname,
          timeout: timeoutConexaoMs,
          // Nunca seguir redirecionamento automaticamente — Task 6 trata cada salto.
        },
        (res) => {
          const pedacos: Buffer[] = [];
          let bytes = 0;
          let truncado = false;

          res.on('data', (pedaco: Buffer) => {
            bytes += pedaco.length;
            if (bytes > maxBytes) {
              truncado = true;
              res.destroy();
              return;
            }
            if (input.metodo === 'GET') pedacos.push(pedaco);
          });

          const finalizar = () => {
            clearTimeout(temporizadorTotal);
            resolve({
              statusCode: res.statusCode ?? 0,
              latenciaMs: Date.now() - inicio,
              tamanhoBytes: bytes,
              headers: filtrarHeaders(res.headers),
              body: input.metodo === 'GET' ? Buffer.concat(pedacos).toString('utf8') : null,
              truncado,
            });
          };

          res.on('end', finalizar);
          res.on('close', () => {
            if (truncado) finalizar();
          });
        },
      );

      const temporizadorTotal = setTimeout(() => {
        req.destroy(new CollectorError('timeout', `estourou ${timeoutTotalMs}ms em ${url.hostname}`));
      }, timeoutTotalMs);

      req.on('timeout', () => {
        req.destroy(new CollectorError('timeout', `conexão não estabelecida em ${timeoutConexaoMs}ms`));
      });

      req.on('error', (err) => {
        clearTimeout(temporizadorTotal);
        reject(
          err instanceof CollectorError
            ? err
            : new CollectorError('rede', `${err.name}: ${err.message} em ${url.hostname}`),
        );
      });

      req.end();
    });
  };
}

function filtrarHeaders(brutos: http.IncomingHttpHeaders): Record<string, string> {
  const saida: Record<string, string> = {};
  for (const nome of HEADERS_PERSISTIDOS) {
    const valor = brutos[nome];
    if (typeof valor === 'string') saida[nome] = valor;
  }
  return saida;
}
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/net/safe-fetch.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/net/safe-fetch.ts tests/net/safe-fetch.test.ts
git commit -m "feat(net): safeFetch com pin de IP, timeouts e allowlist de headers"
```

---

### Task 5: safeFetch — teto de bytes

**Files:**
- Modify: `src/net/safe-fetch.ts` (já contém o corte; esta task prova o comportamento sob stream grande)
- Test: `tests/net/safe-fetch-limites.test.ts`

**Interfaces:**
- Consumes: `createSafeFetch` (Task 4)
- Produces: nenhuma interface nova. Garante `truncado: true` e destruição do socket.

> Vale aqui a emenda da Task 4 sobre desvio de política em teste: os lookups
> deste arquivo alcançam o servidor local e portanto **não** exercem a política de
> endereço. Usar `lookupSemPolitica` e repetir o aviso no topo do arquivo.

> **EMENDA (2026-08-04) — o Step 3 como escrito abaixo propaga um bug: corrigido**
>
> **A Task 6 monta em cima deste código. Ler antes de aplicar o Step 3 literal.**
>
> O Step 3 troca `res.on('close', () => { if (truncado) finalizar(); })` por
> `res.on('close', finalizar)` incondicional e acrescenta
> `res.on('error', finalizar)`. A intenção era idempotência do corte — mas quem
> resolve idempotência é a flag `finalizado`; o `close` incondicional entrou de
> carona e trouxe erro de semântica.
>
> Efeito: conexão que cai no meio do corpo passa a **resolver** com corpo parcial
> e `truncado: false` — observação que parece legítima. Num monitor de contrato
> isso é o pior desfecho possível: o shape amputado vira "campo obrigatório
> sumiu" e o agente abre incidente sem nada ter mudado na API do cliente. Como o
> `req.on('error')` normalmente ganha a corrida, apareceria em talvez uma coleta
> em mil — intermitente, e caríssimo de diagnosticar com o sistema de pé.
>
> Aplicado: `close` volta a finalizar **só** quando `truncado`; a flag
> `finalizado` fica; `res.on('error', finalizar)` **sai**. Erro de resposta
> rejeita, nunca resolve.
>
> **Medido no Node 22.14, e contraria a suposição de que basta deixar a rejeição
> com o `req.on('error')`:** num corte no meio do corpo o `req` emite só `'close'`
> — nunca `'error'`. Quem carrega o `ECONNRESET` é o `res`:
>
> ```
> [res] aborted  bytes = 200
> [req] close
> [res] error ECONNRESET bytes = 200
> [res] close  bytes = 200
> ```
>
> Sem handler no `res`, a promise **fica pendurada para sempre** — pior que
> resolver parcial, porque nem o `temporizadorTotal` a resgata: `req.destroy()`
> depois do `'close'` do `req` é no-op. Por isso `res.on('error', falhar)`, onde
> `falhar` **rejeita**. `finalizado` e `falhar` subiram para o escopo do executor
> da Promise, compartilhados pelas duas pontas — o desfecho é um só e `req` e
> `res` erram em fases diferentes da mesma coleta. O `req.on('error')` virou
> `req.on('error', falhar)`, mesma semântica de antes.
>
> Preso por `rejeita quando a conexão cai no meio do corpo` (rota
> `/corta-no-meio`), que antes desta correção estourava o `testTimeout` de 20s em
> vez de rejeitar.

> **EMENDA (2026-08-04) — `ignora Content-Length mentiroso`: teste impossível, virou dois**
>
> O teste como escrito no Step 1 (`content-length: 5` com 300 KB no corpo,
> esperando `tamanhoBytes === 300_000`) **não passa com nenhuma implementação**
> sobre `http.request`. Medido no Node 22.14 com cliente cru, sem nada nosso no
> meio:
>
> ```
> [cliente] req error: HPE_INVALID_CONSTANT Parse Error: Expected HTTP/
> [cliente] end, bytes = 5
> ```
>
> O servidor põe os 300 KB no fio, mas quem define o enquadramento é o
> `Content-Length`: o parser encerra o corpo em 5 bytes e lê o resto como
> **resposta nova**. `tamanhoBytes` é 5, nunca 300 000. Não é servidor mentiroso
> que nos engana — é violação de protocolo cortada antes de chegar em nós. Passar
> exigiria abandonar o cliente HTTP e parsear socket cru.
>
> A propriedade que o teste queria prender é legítima, e virou **dois** testes,
> porque são duas propriedades distintas:
>
> 1. `conta bytes que chegam, sem header em que confiar` — rota `/chunked`, sem
>    `content-length`, 10 × 1 000 bytes. Cenário certo: não existe header em que
>    confiar, então a contagem é a única fonte de verdade. Afirma também que
>    `headers['content-length']` é `undefined`, senão o teste não prova de onde
>    veio o número. Este número alimenta o detector — não pode ficar coberto só de
>    forma indireta pelos testes de truncamento.
> 2. `corpo mal enquadrado vira erro de rede` — mantém a rota
>    `/mente-content-length` e afirma `code: 'rede'`. Falha fechada aqui é
>    requisito, não detalhe: resposta violando protocolo entrando como observação
>    normal faria o shape amputado virar "campo sumiu".

- [ ] **Step 1: Escrever o teste falhando**

`tests/net/safe-fetch-limites.test.ts`:
```ts
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createSafeFetch } from '../../src/net/safe-fetch.js';

let servidor: http.Server;
let base: string;
let bytesEnviados = 0;

beforeAll(async () => {
  servidor = http.createServer((req, res) => {
    if (req.url === '/gigante') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const pedaco = Buffer.alloc(64 * 1024, 0x61);
      let parou = false;
      res.on('close', () => { parou = true; });
      const enviar = () => {
        if (parou || bytesEnviados > 20 * 1024 * 1024) return void res.end();
        bytesEnviados += pedaco.length;
        if (res.write(pedaco)) setImmediate(enviar);
        else res.once('drain', enviar);
      };
      enviar();
      return;
    }
    if (req.url === '/mente-content-length') {
      res.writeHead(200, { 'content-length': '5' });
      res.end(Buffer.alloc(300_000, 0x62));
      return;
    }
    if (req.url === '/lento') {
      setTimeout(() => { res.writeHead(200); res.end('tarde'); }, 3_000);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => servidor.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(servidor.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => servidor.close(() => r()));
});

const criar = (maxBytes: number, timeoutTotalMs = 15_000) =>
  createSafeFetch({
    lookup: ((h, o, cb) => cb(null, '127.0.0.1', 4)) as never,
    protocolosPermitidos: ['http:'],
    maxBytes,
    timeoutTotalMs,
  });

describe('safeFetch — limites de recurso', () => {
  it('corta o corpo no teto e marca truncado', async () => {
    const r = await criar(1_048_576)({ url: `${base}/gigante`, metodo: 'GET' });
    expect(r.truncado).toBe(true);
    expect(r.tamanhoBytes).toBeLessThan(2_000_000);
  });

  it('encerra a conexão em vez de drenar o stream inteiro', async () => {
    bytesEnviados = 0;
    await criar(262_144)({ url: `${base}/gigante`, metodo: 'GET' });
    await new Promise((r) => setTimeout(r, 200));
    expect(bytesEnviados).toBeLessThan(10 * 1024 * 1024);
  });

  it('ignora Content-Length mentiroso e conta bytes reais', async () => {
    const r = await criar(1_048_576)({ url: `${base}/mente-content-length`, metodo: 'GET' });
    expect(r.tamanhoBytes).toBe(300_000);
  });

  it('estoura timeout total em resposta lenta', async () => {
    await expect(
      criar(1_048_576, 500)({ url: `${base}/lento`, metodo: 'GET' }),
    ).rejects.toMatchObject({ code: 'timeout' });
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/net/safe-fetch-limites.test.ts`
Expected: FAIL no teste de truncamento se `res.destroy()` não estiver disparando `finalizar` — corrigir na Step 3

- [ ] **Step 3: Ajustar a implementação**

Em `src/net/safe-fetch.ts`, garantir que o corte seja idempotente e que `finalizar` rode uma única vez. Substituir o bloco do handler de resposta por:

```ts
        (res) => {
          const pedacos: Buffer[] = [];
          let bytes = 0;
          let truncado = false;
          let finalizado = false;

          const finalizar = () => {
            if (finalizado) return;
            finalizado = true;
            clearTimeout(temporizadorTotal);
            resolve({
              statusCode: res.statusCode ?? 0,
              latenciaMs: Date.now() - inicio,
              tamanhoBytes: bytes,
              headers: filtrarHeaders(res.headers),
              body: input.metodo === 'GET' ? Buffer.concat(pedacos).toString('utf8') : null,
              truncado,
            });
          };

          res.on('data', (pedaco: Buffer) => {
            bytes += pedaco.length;
            if (bytes > maxBytes) {
              truncado = true;
              res.destroy();
              finalizar();
              return;
            }
            if (input.metodo === 'GET') pedacos.push(pedaco);
          });

          res.on('end', finalizar);
          res.on('close', finalizar);
          res.on('error', finalizar);
        },
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/net/safe-fetch-limites.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/net/safe-fetch.ts tests/net/safe-fetch-limites.test.ts
git commit -m "feat(net): corte de corpo no teto de bytes com encerramento de conexão"
```

---

### Task 6: safeFetch — redirecionamento revalidado

**Files:**
- Modify: `src/net/safe-fetch.ts`
- Test: `tests/net/safe-fetch-redirect.test.ts`

**Interfaces:**
- Consumes: `createSafeFetch` (Task 4)
- Produces: comportamento de redirect dentro de `safeFetch`. Nenhuma assinatura nova. `maxRedirects` default 3.

> Vale aqui a emenda da Task 4 sobre desvio de política em teste: usar
> `lookupSemPolitica` e repetir o aviso no topo do arquivo.
>
> **Atenção adicional:** o teste `bloqueia redirect para endereço interno` aponta
> o `location` para `http://169.254.169.254/…`, que é **IP literal** — e host em IP
> literal não passa pelo `lookup` nenhuma vez (medido: `lookup chamado 0 vezes`).
> O `lookupReal` do teste nunca dispara, então o teste não pode passar como está
> escrito. Depende da decisão sobre validar `url.hostname` quando já é IP literal
> (ver emenda em aberto na Task 4).

> **EMENDA (2026-08-05) — validação de IP literal: DECIDIDO A FAVOR, implementado**
>
> Fecha o item que a Task 4 deixou **EM ABERTO**. Decidido implementar a validação
> de `url.hostname` contra `isPublicIp` quando `net.isIP()` já reconhece um IP,
> porque sem ela a política de endereço simplesmente não existe para destino em IP
> literal — `safeFetch({ url: 'https://169.254.169.254/latest/meta-data/' })`
> conecta no serviço de metadados da nuvem sem consultar o classificador. Sem essa
> decisão o teste `bloqueia redirect para endereço interno` desta task não tem como
> passar.
>
> O bloco vive **dentro de `executarUmSalto`**, não no laço: é o que faz a
> checagem valer em todo salto de redirect e não só no primeiro. Literal IPv6 tem
> os colchetes removidos antes de classificar, mesmo tratamento que a Task 3 dá no
> `guarded-lookup`.
>
> **Consequência medida nas Tasks 4 e 5, e é preciso saber disto antes de rodar a
> suíte:** os dois arquivos montavam `base = http://127.0.0.1:${porta}`, e
> loopback em IP literal passa a ser recusado na entrada. Resultado: **11 testes
> falhando** (5 em `safe-fetch.test.ts`, 6 em `safe-fetch-limites.test.ts`), todos
> com `code: 'bloqueado'` antes de qualquer conexão. Não era regressão de
> comportamento — era a base do teste virando destino proibido.
>
> Corrigido trocando a base por `http://alvo.exemplo.com:${porta}`, com o
> `lookupSemPolitica` que os dois arquivos já tinham fixando o nome em
> `127.0.0.1`. **Nenhuma asserção foi alterada**, só o endereço da base; o
> transporte segue exercido igual. É o mesmo padrão que o teste `envia o hostname
> no header Host` da Task 4 já usava.
>
> O ramo `else` do bloco (hostname com último rótulo numérico → `url_invalida`) é
> inalcançável pelo motivo que a Task 4 mediu: `new URL()` canonicaliza host
> numérico antes de qualquer código nosso, então quem chega ali já é IP e cai no
> ramo de cima. Fica como rede de segurança declarada, sem teste — não há entrada
> que o alcance.

> **EMENDA (2026-08-05) — dois defeitos no código do Step 3: corrigidos**
>
> O Step 3 como escrito abaixo **não compila e vaza credencial**. Ler antes de
> aplicar literal.
>
> 1. `resultado.headers['location'] ?? resultado.headersRedirect?.location` —
>    `headersRedirect` não existe em `SafeFetchResult` e nunca existiu em task
>    nenhuma. `npm run typecheck` quebra com `TS2339`. O fallback é supérfluo: o
>    Step 3 já acrescenta `'location'` a `HEADERS_PERSISTIDOS`, que é justamente o
>    que faz o header chegar ao laço. Ficou só `resultado.headers['location']`.
>
> 2. `hostAnterior` começa `null` e só é atribuído **depois** do teste de troca de
>    host. No primeiro salto `hostAnterior !== null` é falso, então a filtragem não
>    roda e **o primeiro redirect cross-host leva o `Authorization` junto** — o
>    vazamento exato que o comentário logo acima diz impedir, e uma violação direta
>    da regra "credencial de terceiro nunca em log, mensagem de erro ou retorno de
>    API". Como o caso comum é redirect same-host, o defeito só apareceria contra
>    um destino que redireciona para fora.
>
>    A variável saiu inteira. A comparação passou a ser contra o host de **agora**:
>    `proxima.host !== new URL(urlAtual).host`. Não existe "salto anterior" a
>    considerar — o que importa é se este pulo troca de host.
>
> **EM ABERTO — o teste desta correção não existe.** O teste `não repassa header
> de autorização em troca de host` do Step 1 **não exerce troca de host**: o
> `location` de `/para-ok` aponta para `${base}/ok`, mesmo host e mesma porta, e a
> única asserção é `statusCode === 200` — que vale com ou sem a filtragem. O ramo
> de queda da credencial não é coberto por asserção nenhuma, e a correção do item 2
> foi feita por leitura, não por teste vermelho. Prender de verdade exige um
> segundo servidor em outra porta e o eco do `authorization` recebido lá. Fora do
> escopo escrito desta task; decidir antes da Task 9.

- [ ] **Step 1: Escrever o teste falhando**

`tests/net/safe-fetch-redirect.test.ts`:
```ts
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createSafeFetch } from '../../src/net/safe-fetch.js';
import { createGuardedLookup } from '../../src/net/guarded-lookup.js';

let servidor: http.Server;
let porta: number;
let base: string;

beforeAll(async () => {
  servidor = http.createServer((req, res) => {
    if (req.url === '/para-interno') {
      res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }
    if (req.url === '/para-ok') {
      res.writeHead(302, { location: `${base}/ok` });
      res.end();
      return;
    }
    if (req.url?.startsWith('/loop')) {
      res.writeHead(302, { location: `${base}/loop` });
      res.end();
      return;
    }
    if (req.url === '/ok') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => servidor.listen(0, '127.0.0.1', r));
  porta = (servidor.address() as AddressInfo).port;
  base = `http://127.0.0.1:${porta}`;
});

afterAll(async () => {
  await new Promise<void>((r) => servidor.close(() => r()));
});

const lookupPermissivo = ((h: string, o: unknown, cb: Function) => cb(null, '127.0.0.1', 4)) as never;

describe('safeFetch — redirecionamento', () => {
  it('segue redirect para destino permitido', async () => {
    const f = createSafeFetch({ lookup: lookupPermissivo, protocolosPermitidos: ['http:'] });
    const r = await f({ url: `${base}/para-ok`, metodo: 'GET' });
    expect(r.statusCode).toBe(200);
    expect(r.body).toBe('{"ok":true}');
  });

  it('bloqueia redirect para endereço interno', async () => {
    // lookup real de política: 169.254.169.254 é bloqueado pelo classificador
    const lookupReal = createGuardedLookup((h, cb) =>
      cb(null, [{ address: h === '127.0.0.1' ? '127.0.0.1' : h, family: 4 }]),
    );
    const f = createSafeFetch({
      lookup: ((h: string, o: unknown, cb: Function) =>
        h === '127.0.0.1' ? cb(null, '127.0.0.1', 4) : lookupReal(h, o as never, cb as never)) as never,
      protocolosPermitidos: ['http:'],
    });
    await expect(f({ url: `${base}/para-interno`, metodo: 'GET' })).rejects.toMatchObject({
      code: 'bloqueado',
    });
  });

  it('para no teto de saltos', async () => {
    const f = createSafeFetch({
      lookup: lookupPermissivo,
      protocolosPermitidos: ['http:'],
      maxRedirects: 2,
    });
    await expect(f({ url: `${base}/loop`, metodo: 'GET' })).rejects.toMatchObject({
      code: 'bloqueado',
    });
  });

  it('não repassa header de autorização em troca de host', async () => {
    const f = createSafeFetch({ lookup: lookupPermissivo, protocolosPermitidos: ['http:'] });
    const r = await f({
      url: `${base}/para-ok`,
      metodo: 'GET',
      headers: { Authorization: 'Bearer segredo' },
    });
    expect(r.statusCode).toBe(200);
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/net/safe-fetch-redirect.test.ts`
Expected: FAIL — safeFetch devolve 302 em vez de seguir

- [ ] **Step 3: Implementar o laço de saltos**

Em `src/net/safe-fetch.ts`, renomear a função interna que faz uma requisição para `executarUmSalto` e envolver num laço. Adicionar ao topo do módulo:

```ts
const STATUS_REDIRECT = new Set([301, 302, 303, 307, 308]);
```

E substituir o corpo de `safeFetch` retornado pela fábrica por:

```ts
  return async function safeFetch(input: SafeFetchInput): Promise<SafeFetchResult> {
    const maxRedirects = config.maxRedirects ?? 3;
    let urlAtual = input.url;
    let headersAtuais = input.headers ?? {};
    let hostAnterior: string | null = null;

    for (let salto = 0; salto <= maxRedirects; salto += 1) {
      const resultado = await executarUmSalto({ ...input, url: urlAtual, headers: headersAtuais });

      if (!STATUS_REDIRECT.has(resultado.statusCode)) return resultado;

      const destino = resultado.headers['location'] ?? resultado.headersRedirect?.location;
      if (!destino) return resultado;

      let proxima: URL;
      try {
        proxima = new URL(destino, urlAtual);
      } catch {
        throw new CollectorError('url_invalida', `location não parseável: ${destino}`);
      }

      // Troca de host derruba credencial — nunca vazar token para destino novo.
      if (hostAnterior !== null && proxima.host !== hostAnterior) {
        headersAtuais = Object.fromEntries(
          Object.entries(headersAtuais).filter(([k]) => k.toLowerCase() !== 'authorization'),
        );
      }
      hostAnterior = new URL(urlAtual).host;
      urlAtual = proxima.toString();
    }

    throw new CollectorError('bloqueado', `excedeu ${maxRedirects} redirecionamentos`);
  };
```

Para que `location` chegue ao laço, incluir `'location'` em `HEADERS_PERSISTIDOS`:

```ts
export const HEADERS_PERSISTIDOS = [
  'content-type',
  'content-length',
  'cache-control',
  'strict-transport-security',
  'access-control-allow-origin',
  'x-ratelimit-limit',
  'x-ratelimit-remaining',
  'retry-after',
  'location',
] as const;
```

Cada iteração chama `executarUmSalto`, que refaz a validação de protocolo e o `lookup` — ou seja, **cada salto é uma requisição nova, validada do zero**.

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/net/safe-fetch-redirect.test.ts`
Expected: PASS

- [ ] **Step 5: Rodar a suíte inteira de rede**

Run: `npx vitest run tests/net`
Expected: PASS em todos os arquivos

- [ ] **Step 6: Commit**

```bash
git add src/net/safe-fetch.ts tests/net/safe-fetch-redirect.test.ts
git commit -m "feat(net): redirecionamento manual com revalidação por salto"
```

---

### Task 7: Detecção de formato

**Files:**
- Create: `src/normalize/formats.ts`
- Test: `tests/normalize/formats.test.ts`

**Interfaces:**
- Consumes: nada
- Produces: `detectFormat(valor: string | number): Formato | undefined`; `type Formato = 'uuid' | 'iso8601' | 'epoch_s' | 'epoch_ms' | 'email' | 'url' | 'numerico_string'`

- [ ] **Step 1: Escrever o teste falhando**

`tests/normalize/formats.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { detectFormat } from '../../src/normalize/formats.js';

describe('detectFormat', () => {
  it('reconhece uuid', () => {
    expect(detectFormat('9f3c1e5a-1b2c-4d3e-8f90-abcdef123456')).toBe('uuid');
  });

  it('reconhece iso8601', () => {
    expect(detectFormat('2026-08-04T10:00:00Z')).toBe('iso8601');
    expect(detectFormat('2026-08-04T10:00:00.123-03:00')).toBe('iso8601');
  });

  it('reconhece email e url', () => {
    expect(detectFormat('pedro@aithos.com.br')).toBe('email');
    expect(detectFormat('https://exemplo.com/a')).toBe('url');
  });

  it('distingue epoch em segundos de milissegundos', () => {
    expect(detectFormat(1_754_308_800)).toBe('epoch_s');
    expect(detectFormat(1_754_308_800_000)).toBe('epoch_ms');
  });

  it('não confunde valor monetário com epoch', () => {
    expect(detectFormat(149.9)).toBeUndefined();
    expect(detectFormat(42)).toBeUndefined();
  });

  it('reconhece número em string', () => {
    expect(detectFormat('149.90')).toBe('numerico_string');
  });

  it('devolve undefined para texto comum', () => {
    expect(detectFormat('pedido confirmado')).toBeUndefined();
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/normalize/formats.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/normalize/formats.ts`:
```ts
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
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/normalize/formats.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/normalize/formats.ts tests/normalize/formats.test.ts
git commit -m "feat(normalize): detecção de formato de valor"
```

---

### Task 8: Normalização de shape e hash

**Files:**
- Create: `src/normalize/shape.ts`
- Test: `tests/normalize/shape.test.ts`

**Interfaces:**
- Consumes: `detectFormat`, `Formato` (Task 7)
- Produces:
  - `type Tipo = 'string' | 'number' | 'boolean' | 'null' | 'object' | 'array' | 'mixed'`
  - `interface FieldShape { tipo: Tipo; formato?: Formato; cardinalidade?: number }`
  - `type Shape = Record<string, FieldShape>`
  - `normalizeShape(body: unknown): Shape`
  - `shapeHash(shape: Shape): string`
  - `parseBodySeguro(texto: string | null): unknown`

- [ ] **Step 1: Escrever o teste falhando**

`tests/normalize/shape.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { normalizeShape, shapeHash, parseBodySeguro } from '../../src/normalize/shape.js';

const pedido = {
  id: '9f3c1e5a-1b2c-4d3e-8f90-abcdef123456',
  total: 149.9,
  criado_em: '2026-08-04T10:00:00Z',
  cliente: { email: 'a@b.com' },
  itens: [{ sku: 'X1' }, { sku: 'X2' }],
};

describe('normalizeShape', () => {
  it('achata caminhos com tipo e formato', () => {
    const s = normalizeShape(pedido);
    expect(s['id']).toEqual({ tipo: 'string', formato: 'uuid' });
    expect(s['total']).toEqual({ tipo: 'number' });
    expect(s['criado_em']).toEqual({ tipo: 'string', formato: 'iso8601' });
    expect(s['cliente.email']).toEqual({ tipo: 'string', formato: 'email' });
  });

  it('registra array com cardinalidade e mescla elementos', () => {
    const s = normalizeShape(pedido);
    expect(s['itens[]']).toEqual({ tipo: 'array', cardinalidade: 2 });
    expect(s['itens[].sku']).toEqual({ tipo: 'string' });
  });

  it('não guarda nenhum valor', () => {
    const serializado = JSON.stringify(normalizeShape(pedido));
    expect(serializado).not.toContain('a@b.com');
    expect(serializado).not.toContain('X1');
    expect(serializado).not.toContain('149.9');
  });

  it('marca tipo mixed quando elementos do array divergem', () => {
    const s = normalizeShape({ itens: [{ sku: 'A' }, { sku: 7 }] });
    expect(s['itens[].sku']).toEqual({ tipo: 'mixed' });
  });

  it('trata null e array vazio', () => {
    const s = normalizeShape({ cupom: null, tags: [] });
    expect(s['cupom']).toEqual({ tipo: 'null' });
    expect(s['tags[]']).toEqual({ tipo: 'array', cardinalidade: 0 });
  });
});

describe('shapeHash', () => {
  it('é igual para mesma estrutura com valores diferentes', () => {
    const a = normalizeShape({ id: '9f3c1e5a-1b2c-4d3e-8f90-abcdef123456', n: 1 });
    const b = normalizeShape({ id: '11111111-2222-4333-8444-555555555555', n: 2 });
    expect(shapeHash(a)).toBe(shapeHash(b));
  });

  it('ignora ordem das chaves', () => {
    expect(shapeHash(normalizeShape({ a: 1, b: 'x' }))).toBe(
      shapeHash(normalizeShape({ b: 'x', a: 1 })),
    );
  });

  it('muda quando um campo some', () => {
    const antes = normalizeShape({ a: 1, b: 'x' });
    const depois = normalizeShape({ a: 1 });
    expect(shapeHash(antes)).not.toBe(shapeHash(depois));
  });

  it('muda quando o formato muda', () => {
    const antes = normalizeShape({ d: '2026-08-04T10:00:00Z' });
    const depois = normalizeShape({ d: 1_754_308_800_000 });
    expect(shapeHash(antes)).not.toBe(shapeHash(depois));
  });
});

describe('parseBodySeguro', () => {
  it('devolve undefined para corpo não-JSON', () => {
    expect(parseBodySeguro('<html></html>')).toBeUndefined();
    expect(parseBodySeguro(null)).toBeUndefined();
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/normalize/shape.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/normalize/shape.ts`:
```ts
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
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/normalize/shape.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/normalize/shape.ts tests/normalize/shape.test.ts
git commit -m "feat(normalize): shape sem valores e hash estável"
```

---

### Task 9: Migração do banco e cliente

**Files:**
- Create: `migrations/001_coletor.sql`
- Create: `src/db/types.ts`
- Create: `src/db/client.ts`
- Test: `tests/db/types.test.ts`

**Interfaces:**
- Consumes: `Shape` (Task 8)
- Produces: tipos `ApiRow`, `EndpointRow`, `CredentialRow`, `ObservationInsert`; `criarClienteDb(url: string): Sql`

- [ ] **Step 1: Escrever a migração**

`migrations/001_coletor.sql`:
```sql
create type api_status as enum ('pendente', 'calibrando', 'ativa', 'pausada');
create type metodo_verificacao as enum ('dns_txt', 'header');
create type endpoint_fase as enum ('calibracao', 'ativo', 'pausado');
create type metodo_http as enum ('GET', 'HEAD');

create table apis (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references auth.users(id) on delete cascade,
  nome text not null,
  base_url text not null check (base_url like 'https://%'),
  host text not null,
  status api_status not null default 'pendente',
  metodo_verificacao metodo_verificacao not null default 'dns_txt',
  token_verificacao text not null,
  verificado_em timestamptz,
  criado_em timestamptz not null default now()
);
create index apis_tenant_idx on apis (tenant_id);

create table api_credentials (
  id uuid primary key default gen_random_uuid(),
  api_id uuid not null references apis(id) on delete cascade,
  header_name text not null,
  valor_cifrado bytea not null,
  sufixo_visivel text not null,
  criado_em timestamptz not null default now()
);
create unique index api_credentials_api_idx on api_credentials (api_id);

create table endpoints (
  id uuid primary key default gen_random_uuid(),
  api_id uuid not null references apis(id) on delete cascade,
  metodo metodo_http not null default 'GET',
  caminho text not null,
  query jsonb not null default '{}'::jsonb,
  intervalo_seg int not null default 60 check (intervalo_seg >= 60),
  fase endpoint_fase not null default 'calibracao',
  calibracao_ate timestamptz not null default now() + interval '7 days',
  proxima_coleta_em timestamptz not null default now(),
  criado_em timestamptz not null default now()
);
create index endpoints_devidos_idx on endpoints (proxima_coleta_em) where fase <> 'pausado';

create table observations (
  id bigserial primary key,
  endpoint_id uuid not null references endpoints(id) on delete cascade,
  coletado_em timestamptz not null default now(),
  status_code int,
  latencia_ms int,
  tamanho_bytes int,
  truncado boolean not null default false,
  headers jsonb not null default '{}'::jsonb,
  shape jsonb,
  shape_hash text,
  erro_rede text
);
create index observations_endpoint_tempo_idx on observations (endpoint_id, coletado_em desc);

alter table apis enable row level security;
alter table api_credentials enable row level security;
alter table endpoints enable row level security;
alter table observations enable row level security;

create policy apis_do_dono on apis
  for all using (tenant_id = auth.uid());

create policy endpoints_do_dono on endpoints
  for all using (exists (select 1 from apis a where a.id = endpoints.api_id and a.tenant_id = auth.uid()));

create policy observations_do_dono on observations
  for select using (exists (
    select 1 from endpoints e join apis a on a.id = e.api_id
    where e.id = observations.endpoint_id and a.tenant_id = auth.uid()));

-- Credencial nunca é legível por cliente. Só o coletor, com service role.
create policy credenciais_nenhum_acesso on api_credentials
  for all using (false);
```

- [ ] **Step 2: Escrever o teste falhando dos tipos**

`tests/db/types.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { montarUrlDoEndpoint } from '../../src/db/types.js';

describe('montarUrlDoEndpoint', () => {
  it('junta base, caminho e query', () => {
    const url = montarUrlDoEndpoint(
      { base_url: 'https://api.exemplo.com' } as never,
      { caminho: '/v1/pedidos', query: { limite: '10' } } as never,
    );
    expect(url).toBe('https://api.exemplo.com/v1/pedidos?limite=10');
  });

  it('evita barra duplicada', () => {
    const url = montarUrlDoEndpoint(
      { base_url: 'https://api.exemplo.com/' } as never,
      { caminho: '/v1/x', query: {} } as never,
    );
    expect(url).toBe('https://api.exemplo.com/v1/x');
  });
});
```

- [ ] **Step 3: Rodar e confirmar que falha**

Run: `npx vitest run tests/db/types.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 4: Implementar tipos e cliente**

`src/db/types.ts`:
```ts
import type { Shape } from '../normalize/shape.js';

export interface ApiRow {
  id: string;
  tenant_id: string;
  nome: string;
  base_url: string;
  host: string;
  status: 'pendente' | 'calibrando' | 'ativa' | 'pausada';
  metodo_verificacao: 'dns_txt' | 'header';
  token_verificacao: string;
  verificado_em: Date | null;
}

export interface EndpointRow {
  id: string;
  api_id: string;
  metodo: 'GET' | 'HEAD';
  caminho: string;
  query: Record<string, string>;
  intervalo_seg: number;
  fase: 'calibracao' | 'ativo' | 'pausado';
  proxima_coleta_em: Date;
}

export interface CredentialRow {
  id: string;
  api_id: string;
  header_name: string;
  valor_cifrado: Buffer;
  sufixo_visivel: string;
}

export interface ObservationInsert {
  endpoint_id: string;
  status_code: number | null;
  latencia_ms: number | null;
  tamanho_bytes: number | null;
  truncado: boolean;
  headers: Record<string, string>;
  shape: Shape | null;
  shape_hash: string | null;
  erro_rede: string | null;
}

export function montarUrlDoEndpoint(api: ApiRow, endpoint: EndpointRow): string {
  const base = api.base_url.replace(/\/+$/, '');
  const caminho = endpoint.caminho.startsWith('/') ? endpoint.caminho : `/${endpoint.caminho}`;
  const url = new URL(`${base}${caminho}`);
  for (const [chave, valor] of Object.entries(endpoint.query)) {
    url.searchParams.set(chave, valor);
  }
  return url.toString();
}
```

`src/db/client.ts`:
```ts
import postgres from 'postgres';

export type Sql = ReturnType<typeof postgres>;

export function criarClienteDb(url: string): Sql {
  return postgres(url, { max: 5, idle_timeout: 20, transform: { undefined: null } });
}
```

- [ ] **Step 5: Rodar e confirmar que passa**

Run: `npx vitest run tests/db/types.test.ts`
Expected: PASS

- [ ] **Step 6: Aplicar a migração no Supabase**

Rodar manualmente no editor SQL do projeto Supabase, ou via CLI:
```bash
psql "$SUPABASE_DB_URL" -f migrations/001_coletor.sql
```
Conferir: `\d observations` mostra as colunas, e `select * from pg_policies where tablename = 'api_credentials';` mostra a política de negação.

- [ ] **Step 7: Commit**

```bash
git add migrations/001_coletor.sql src/db/types.ts src/db/client.ts tests/db/types.test.ts
git commit -m "feat(db): esquema do coletor com RLS e tipos das linhas"
```

---

### Task 10: Criptografia de credenciais

**Files:**
- Create: `src/secrets/crypto.ts`
- Test: `tests/secrets/crypto.test.ts`

**Interfaces:**
- Consumes: nada
- Produces: `encryptSecret(plain: string, chave: Buffer): Buffer`; `decryptSecret(payload: Buffer, chave: Buffer): string`; `carregarChave(env?: NodeJS.ProcessEnv): Buffer`; `sufixoVisivel(plain: string): string`

- [ ] **Step 1: Escrever o teste falhando**

`tests/secrets/crypto.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { encryptSecret, decryptSecret, carregarChave, sufixoVisivel } from '../../src/secrets/crypto.js';

const chave = randomBytes(32);

describe('crypto de credenciais', () => {
  it('faz ida e volta', () => {
    const cifrado = encryptSecret('Bearer tok_abc123', chave);
    expect(decryptSecret(cifrado, chave)).toBe('Bearer tok_abc123');
  });

  it('não deixa o texto claro visível no payload', () => {
    const cifrado = encryptSecret('Bearer tok_abc123', chave);
    expect(cifrado.toString('utf8')).not.toContain('tok_abc123');
    expect(cifrado.toString('hex')).not.toContain(Buffer.from('tok_abc123').toString('hex'));
  });

  it('gera payload diferente a cada chamada (IV aleatório)', () => {
    const a = encryptSecret('mesmo', chave);
    const b = encryptSecret('mesmo', chave);
    expect(a.equals(b)).toBe(false);
  });

  it('falha ao decifrar com chave errada', () => {
    const cifrado = encryptSecret('segredo', chave);
    expect(() => decryptSecret(cifrado, randomBytes(32))).toThrow();
  });

  it('falha se o payload foi adulterado', () => {
    const cifrado = encryptSecret('segredo', chave);
    cifrado[cifrado.length - 1] ^= 0xff;
    expect(() => decryptSecret(cifrado, chave)).toThrow();
  });

  it('carrega chave de 32 bytes do ambiente', () => {
    const env = { SENTINELA_SECRET_KEY: randomBytes(32).toString('base64') } as NodeJS.ProcessEnv;
    expect(carregarChave(env)).toHaveLength(32);
  });

  it('recusa chave de tamanho errado', () => {
    const env = { SENTINELA_SECRET_KEY: randomBytes(16).toString('base64') } as NodeJS.ProcessEnv;
    expect(() => carregarChave(env)).toThrow(/32 bytes/);
  });

  it('expõe apenas os últimos 4 caracteres', () => {
    expect(sufixoVisivel('Bearer tok_abc123')).toBe('c123');
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/secrets/crypto.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/secrets/crypto.ts`:
```ts
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const IV_BYTES = 12;
const TAG_BYTES = 16;

/** Layout do payload: [iv 12][tag 16][ciphertext]. */
export function encryptSecret(plain: string, chave: Buffer): Buffer {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', chave, iv);
  const texto = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), texto]);
}

export function decryptSecret(payload: Buffer, chave: Buffer): string {
  if (payload.length < IV_BYTES + TAG_BYTES) throw new Error('payload cifrado inválido');
  const iv = payload.subarray(0, IV_BYTES);
  const tag = payload.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
  const texto = payload.subarray(IV_BYTES + TAG_BYTES);
  const decipher = createDecipheriv('aes-256-gcm', chave, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(texto), decipher.final()]).toString('utf8');
}

export function carregarChave(env: NodeJS.ProcessEnv = process.env): Buffer {
  const bruto = env['SENTINELA_SECRET_KEY'];
  if (!bruto) throw new Error('SENTINELA_SECRET_KEY ausente');
  const chave = Buffer.from(bruto, 'base64');
  if (chave.length !== 32) throw new Error('SENTINELA_SECRET_KEY precisa ter 32 bytes em base64');
  return chave;
}

export function sufixoVisivel(plain: string): string {
  return plain.slice(-4);
}
```

Gerar a chave para o ambiente:
```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/secrets/crypto.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/secrets/crypto.ts tests/secrets/crypto.test.ts
git commit -m "feat(secrets): AES-256-GCM para credenciais de terceiro"
```

---

### Task 11: Rate limit por host de destino

**Files:**
- Create: `src/collector/rate-limiter.ts`
- Test: `tests/collector/rate-limiter.test.ts`

**Interfaces:**
- Consumes: nada
- Produces: `class HostRateLimiter { constructor(limitePorMinuto: number, agora?: () => number); tentar(host: string): boolean }`

- [ ] **Step 1: Escrever o teste falhando**

`tests/collector/rate-limiter.test.ts`:
```ts
import { describe, expect, it } from 'vitest';
import { HostRateLimiter } from '../../src/collector/rate-limiter.js';

describe('HostRateLimiter', () => {
  it('permite até o limite e recusa o excedente', () => {
    let t = 0;
    const l = new HostRateLimiter(3, () => t);
    expect(l.tentar('api.exemplo.com')).toBe(true);
    expect(l.tentar('api.exemplo.com')).toBe(true);
    expect(l.tentar('api.exemplo.com')).toBe(true);
    expect(l.tentar('api.exemplo.com')).toBe(false);
  });

  it('conta hosts separadamente', () => {
    let t = 0;
    const l = new HostRateLimiter(1, () => t);
    expect(l.tentar('a.com')).toBe(true);
    expect(l.tentar('b.com')).toBe(true);
    expect(l.tentar('a.com')).toBe(false);
  });

  it('libera depois de um minuto', () => {
    let t = 0;
    const l = new HostRateLimiter(1, () => t);
    expect(l.tentar('a.com')).toBe(true);
    t = 59_000;
    expect(l.tentar('a.com')).toBe(false);
    t = 60_001;
    expect(l.tentar('a.com')).toBe(true);
  });

  it('não cresce indefinidamente na memória', () => {
    let t = 0;
    const l = new HostRateLimiter(10, () => t);
    for (let i = 0; i < 100; i += 1) {
      l.tentar('a.com');
      t += 1_000;
    }
    expect(l.tamanhoJanela('a.com')).toBeLessThanOrEqual(10);
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/collector/rate-limiter.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/collector/rate-limiter.ts`:
```ts
const JANELA_MS = 60_000;

/**
 * Janela deslizante por host de destino, somando TODOS os tenants.
 * Impede que o Sentinela vire origem de tráfego abusivo contra um terceiro.
 */
export class HostRateLimiter {
  private readonly janelas = new Map<string, number[]>();

  constructor(
    private readonly limitePorMinuto: number,
    private readonly agora: () => number = Date.now,
  ) {}

  tentar(host: string): boolean {
    const t = this.agora();
    const janela = (this.janelas.get(host) ?? []).filter((marca) => t - marca < JANELA_MS);

    if (janela.length >= this.limitePorMinuto) {
      this.janelas.set(host, janela);
      return false;
    }

    janela.push(t);
    this.janelas.set(host, janela);
    return true;
  }

  tamanhoJanela(host: string): number {
    const t = this.agora();
    return (this.janelas.get(host) ?? []).filter((marca) => t - marca < JANELA_MS).length;
  }
}
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/collector/rate-limiter.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/collector/rate-limiter.ts tests/collector/rate-limiter.test.ts
git commit -m "feat(collector): janela deslizante por host de destino"
```

---

### Task 12: Prova de propriedade do domínio

**Files:**
- Create: `src/collector/verify-domain.ts`
- Test: `tests/collector/verify-domain.test.ts`

**Interfaces:**
- Consumes: `SafeFetch` (Task 4), `ApiRow` (Task 9)
- Produces: `verifyDomain(input: VerifyDomainInput): Promise<boolean>`; `interface VerifyDomainInput { host: string; baseUrl: string; token: string; metodo: 'dns_txt' | 'header'; resolverTxt: (nome: string) => Promise<string[][]>; safeFetch: SafeFetch }`; `const HEADER_VERIFICACAO = 'x-sentinela-verification'`

- [ ] **Step 1: Escrever o teste falhando**

`tests/collector/verify-domain.test.ts`:
```ts
import { describe, expect, it, vi } from 'vitest';
import { verifyDomain, HEADER_VERIFICACAO } from '../../src/collector/verify-domain.js';
import type { SafeFetchResult } from '../../src/net/safe-fetch.js';

const resposta = (headers: Record<string, string>): SafeFetchResult => ({
  statusCode: 200,
  latenciaMs: 10,
  tamanhoBytes: 0,
  headers,
  body: null,
  truncado: false,
});

describe('verifyDomain — dns_txt', () => {
  it('aceita quando o TXT contém o token', async () => {
    const ok = await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'dns_txt',
      resolverTxt: async () => [['sentinela-verification=abc123']],
      safeFetch: async () => resposta({}),
    });
    expect(ok).toBe(true);
  });

  it('consulta o subdomínio _sentinela', async () => {
    const resolverTxt = vi.fn(async () => [['sentinela-verification=abc123']]);
    await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'dns_txt',
      resolverTxt,
      safeFetch: async () => resposta({}),
    });
    expect(resolverTxt).toHaveBeenCalledWith('_sentinela.api.exemplo.com');
  });

  it('recusa token diferente', async () => {
    const ok = await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'dns_txt',
      resolverTxt: async () => [['sentinela-verification=outro']],
      safeFetch: async () => resposta({}),
    });
    expect(ok).toBe(false);
  });

  it('recusa quando não há registro', async () => {
    const ok = await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'dns_txt',
      resolverTxt: async () => { throw new Error('ENOTFOUND'); },
      safeFetch: async () => resposta({}),
    });
    expect(ok).toBe(false);
  });
});

describe('verifyDomain — header', () => {
  it('aceita quando o header traz o token', async () => {
    const ok = await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'header',
      resolverTxt: async () => [],
      safeFetch: async () => resposta({ [HEADER_VERIFICACAO]: 'abc123' }),
    });
    expect(ok).toBe(true);
  });

  it('usa HEAD para não gerar carga', async () => {
    const safeFetch = vi.fn(async () => resposta({ [HEADER_VERIFICACAO]: 'abc123' }));
    await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'header',
      resolverTxt: async () => [],
      safeFetch,
    });
    expect(safeFetch).toHaveBeenCalledWith(expect.objectContaining({ metodo: 'HEAD' }));
  });

  it('recusa quando a requisição falha', async () => {
    const ok = await verifyDomain({
      host: 'api.exemplo.com',
      baseUrl: 'https://api.exemplo.com',
      token: 'abc123',
      metodo: 'header',
      resolverTxt: async () => [],
      safeFetch: async () => { throw new Error('bloqueado'); },
    });
    expect(ok).toBe(false);
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/collector/verify-domain.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/collector/verify-domain.ts`:
```ts
import type { SafeFetch } from '../net/safe-fetch.js';

export const HEADER_VERIFICACAO = 'x-sentinela-verification';
const PREFIXO_TXT = 'sentinela-verification=';

export interface VerifyDomainInput {
  host: string;
  baseUrl: string;
  token: string;
  metodo: 'dns_txt' | 'header';
  resolverTxt: (nome: string) => Promise<string[][]>;
  safeFetch: SafeFetch;
}

export async function verifyDomain(input: VerifyDomainInput): Promise<boolean> {
  if (input.metodo === 'dns_txt') {
    try {
      const registros = await input.resolverTxt(`_sentinela.${input.host}`);
      return registros.some((partes) => partes.join('') === `${PREFIXO_TXT}${input.token}`);
    } catch {
      return false;
    }
  }

  try {
    const r = await input.safeFetch({ url: input.baseUrl, metodo: 'HEAD' });
    return r.headers[HEADER_VERIFICACAO] === input.token;
  } catch {
    return false;
  }
}
```

Nota: para o método `header` funcionar, incluir `HEADER_VERIFICACAO` em `HEADERS_PERSISTIDOS` no `src/net/safe-fetch.ts`:

```ts
  'x-sentinela-verification',
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/collector/verify-domain.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/collector/verify-domain.ts src/net/safe-fetch.ts tests/collector/verify-domain.test.ts
git commit -m "feat(collector): prova de propriedade do domínio por TXT ou header"
```

---

### Task 13: Orquestração de uma coleta

**Files:**
- Create: `src/collector/collect.ts`
- Test: `tests/collector/collect.test.ts`

**Interfaces:**
- Consumes: `SafeFetch` (4), `normalizeShape`/`shapeHash`/`parseBodySeguro` (8), `montarUrlDoEndpoint`/tipos (9), `decryptSecret` (10), `HostRateLimiter` (11), `CollectorError` (2)
- Produces:
  - `interface CollectDeps { safeFetch: SafeFetch; limiter: HostRateLimiter; chave: Buffer; carregarContexto: (endpointId: string) => Promise<ContextoDeColeta | null>; gravarObservacao: (obs: ObservationInsert) => Promise<void>; log: (evento: Record<string, unknown>) => void }`
  - `interface ContextoDeColeta { api: ApiRow; endpoint: EndpointRow; credencial: CredentialRow | null }`
  - `collectEndpoint(deps: CollectDeps, endpointId: string): Promise<'coletado' | 'pulado'>`

- [ ] **Step 1: Escrever o teste falhando**

`tests/collector/collect.test.ts`:
```ts
import { describe, expect, it, vi } from 'vitest';
import { randomBytes } from 'node:crypto';
import { collectEndpoint, type CollectDeps, type ContextoDeColeta } from '../../src/collector/collect.js';
import { HostRateLimiter } from '../../src/collector/rate-limiter.js';
import { encryptSecret } from '../../src/secrets/crypto.js';
import { CollectorError } from '../../src/net/errors.js';
import type { SafeFetchResult } from '../../src/net/safe-fetch.js';
import type { ObservationInsert } from '../../src/db/types.js';

const chave = randomBytes(32);
const TOKEN = 'Bearer tok_supersecreto';

function contexto(comCredencial = true): ContextoDeColeta {
  return {
    api: {
      id: 'api-1', tenant_id: 't-1', nome: 'X', base_url: 'https://api.exemplo.com',
      host: 'api.exemplo.com', status: 'ativa', metodo_verificacao: 'dns_txt',
      token_verificacao: 'abc', verificado_em: new Date(),
    },
    endpoint: {
      id: 'ep-1', api_id: 'api-1', metodo: 'GET', caminho: '/pedidos',
      query: {}, intervalo_seg: 60, fase: 'ativo', proxima_coleta_em: new Date(),
    },
    credencial: comCredencial
      ? { id: 'c-1', api_id: 'api-1', header_name: 'Authorization', valor_cifrado: encryptSecret(TOKEN, chave), sufixo_visivel: 'reto' }
      : null,
  };
}

function deps(over: Partial<CollectDeps> = {}, ctx = contexto()): { d: CollectDeps; obs: ObservationInsert[]; logs: unknown[] } {
  const obs: ObservationInsert[] = [];
  const logs: unknown[] = [];
  const d: CollectDeps = {
    safeFetch: async (): Promise<SafeFetchResult> => ({
      statusCode: 200, latenciaMs: 42, tamanhoBytes: 8,
      headers: { 'content-type': 'application/json' },
      body: '{"id":"9f3c1e5a-1b2c-4d3e-8f90-abcdef123456"}', truncado: false,
    }),
    limiter: new HostRateLimiter(60),
    chave,
    carregarContexto: async () => ctx,
    gravarObservacao: async (o) => { obs.push(o); },
    log: (e) => { logs.push(e); },
    ...over,
  };
  return { d, obs, logs };
}

describe('collectEndpoint', () => {
  it('grava observação com shape e hash', async () => {
    const { d, obs } = deps();
    const r = await collectEndpoint(d, 'ep-1');
    expect(r).toBe('coletado');
    expect(obs[0]!.status_code).toBe(200);
    expect(obs[0]!.latencia_ms).toBe(42);
    expect(obs[0]!.shape!['id']).toEqual({ tipo: 'string', formato: 'uuid' });
    expect(obs[0]!.shape_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('nunca persiste o valor do corpo', async () => {
    const { d, obs } = deps();
    await collectEndpoint(d, 'ep-1');
    expect(JSON.stringify(obs[0])).not.toContain('9f3c1e5a');
  });

  it('injeta a credencial decifrada no header', async () => {
    const safeFetch = vi.fn(async () => ({
      statusCode: 200, latenciaMs: 1, tamanhoBytes: 2, headers: {}, body: '{}', truncado: false,
    }));
    const { d } = deps({ safeFetch });
    await collectEndpoint(d, 'ep-1');
    expect(safeFetch).toHaveBeenCalledWith(
      expect.objectContaining({ headers: { Authorization: TOKEN } }),
    );
  });

  it('nunca escreve a credencial em log', async () => {
    const { d, logs } = deps();
    await collectEndpoint(d, 'ep-1');
    expect(JSON.stringify(logs)).not.toContain('tok_supersecreto');
  });

  it('grava erro_rede quando o destino é bloqueado', async () => {
    const { d, obs } = deps({
      safeFetch: async () => { throw new CollectorError('bloqueado', 'IP interno 10.0.0.1'); },
    });
    await collectEndpoint(d, 'ep-1');
    expect(obs[0]!.erro_rede).toBe('bloqueado');
    expect(obs[0]!.status_code).toBeNull();
    expect(JSON.stringify(obs[0])).not.toContain('10.0.0.1');
  });

  it('pula quando a API não foi verificada', async () => {
    const ctx = contexto();
    ctx.api.verificado_em = null;
    const { d, obs } = deps({}, ctx);
    expect(await collectEndpoint(d, 'ep-1')).toBe('pulado');
    expect(obs).toHaveLength(0);
  });

  it('pula quando o rate limit do host estourou', async () => {
    const limiter = new HostRateLimiter(0);
    const { d, obs } = deps({ limiter });
    expect(await collectEndpoint(d, 'ep-1')).toBe('pulado');
    expect(obs).toHaveLength(0);
  });

  it('grava shape nulo quando o corpo não é JSON', async () => {
    const { d, obs } = deps({
      safeFetch: async () => ({
        statusCode: 200, latenciaMs: 5, tamanhoBytes: 13,
        headers: {}, body: '<html></html>', truncado: false,
      }),
    });
    await collectEndpoint(d, 'ep-1');
    expect(obs[0]!.shape).toBeNull();
    expect(obs[0]!.shape_hash).toBeNull();
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/collector/collect.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar**

`src/collector/collect.ts`:
```ts
import { CollectorError } from '../net/errors.js';
import type { SafeFetch } from '../net/safe-fetch.js';
import { normalizeShape, parseBodySeguro, shapeHash } from '../normalize/shape.js';
import { decryptSecret } from '../secrets/crypto.js';
import { montarUrlDoEndpoint, type ApiRow, type CredentialRow, type EndpointRow, type ObservationInsert } from '../db/types.js';
import type { HostRateLimiter } from './rate-limiter.js';

export interface ContextoDeColeta {
  api: ApiRow;
  endpoint: EndpointRow;
  credencial: CredentialRow | null;
}

export interface CollectDeps {
  safeFetch: SafeFetch;
  limiter: HostRateLimiter;
  chave: Buffer;
  carregarContexto: (endpointId: string) => Promise<ContextoDeColeta | null>;
  gravarObservacao: (obs: ObservationInsert) => Promise<void>;
  log: (evento: Record<string, unknown>) => void;
}

export async function collectEndpoint(
  deps: CollectDeps,
  endpointId: string,
): Promise<'coletado' | 'pulado'> {
  const ctx = await deps.carregarContexto(endpointId);
  if (!ctx) return 'pulado';

  if (ctx.api.verificado_em === null) {
    deps.log({ evento: 'pulado', motivo: 'dominio_nao_verificado', endpoint_id: endpointId });
    return 'pulado';
  }

  if (ctx.endpoint.fase === 'pausado') {
    deps.log({ evento: 'pulado', motivo: 'endpoint_pausado', endpoint_id: endpointId });
    return 'pulado';
  }

  if (!deps.limiter.tentar(ctx.api.host)) {
    deps.log({ evento: 'pulado', motivo: 'rate_limit_host', endpoint_id: endpointId });
    return 'pulado';
  }

  const headers: Record<string, string> = {};
  if (ctx.credencial) {
    // O valor decifrado vive apenas nesta variável e vai direto para o safeFetch.
    headers[ctx.credencial.header_name] = decryptSecret(ctx.credencial.valor_cifrado, deps.chave);
  }

  const url = montarUrlDoEndpoint(ctx.api, ctx.endpoint);

  try {
    const r = await deps.safeFetch({ url, metodo: ctx.endpoint.metodo, headers });
    const corpo = parseBodySeguro(r.body);
    const shape = corpo === undefined ? null : normalizeShape(corpo);

    await deps.gravarObservacao({
      endpoint_id: endpointId,
      status_code: r.statusCode,
      latencia_ms: r.latenciaMs,
      tamanho_bytes: r.tamanhoBytes,
      truncado: r.truncado,
      headers: r.headers,
      shape,
      shape_hash: shape ? shapeHash(shape) : null,
      erro_rede: null,
    });

    deps.log({ evento: 'coletado', endpoint_id: endpointId, status: r.statusCode, latencia_ms: r.latenciaMs });
    return 'coletado';
  } catch (erro) {
    // Só o código do erro é persistido. O detalhe interno pode conter IP de rede
    // privada e não pode chegar ao usuário nem ao banco.
    const codigo = erro instanceof CollectorError ? erro.code : 'rede';

    await deps.gravarObservacao({
      endpoint_id: endpointId,
      status_code: null,
      latencia_ms: null,
      tamanho_bytes: null,
      truncado: false,
      headers: {},
      shape: null,
      shape_hash: null,
      erro_rede: codigo,
    });

    deps.log({ evento: 'falha', endpoint_id: endpointId, codigo });
    return 'coletado';
  }
}
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/collector/collect.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/collector/collect.ts tests/collector/collect.test.ts
git commit -m "feat(collector): orquestração de coleta com injeção de credencial isolada"
```

---

### Task 14: Runner e entrypoint

**Files:**
- Create: `src/collector/runner.ts`
- Create: `src/collector/main.ts`
- Create: `Dockerfile`
- Test: `tests/collector/runner.test.ts`

**Interfaces:**
- Consumes: `collectEndpoint`, `CollectDeps` (Task 13), `criarClienteDb` (Task 9), `carregarChave` (Task 10), `createSafeFetch`/`createGuardedLookup` (Tasks 3–4)
- Produces: `tick(deps: TickDeps): Promise<number>`; `interface TickDeps { buscarDevidos: (agora: Date) => Promise<string[]>; coletar: (endpointId: string) => Promise<'coletado' | 'pulado'>; reagendar: (endpointId: string) => Promise<void>; agora: () => Date; concorrencia?: number }`

- [ ] **Step 1: Escrever o teste falhando**

`tests/collector/runner.test.ts`:
```ts
import { describe, expect, it, vi } from 'vitest';
import { tick } from '../../src/collector/runner.js';

describe('tick', () => {
  it('coleta todos os endpoints devidos', async () => {
    const coletar = vi.fn(async () => 'coletado' as const);
    const reagendar = vi.fn(async () => {});
    const n = await tick({
      buscarDevidos: async () => ['ep-1', 'ep-2', 'ep-3'],
      coletar,
      reagendar,
      agora: () => new Date(0),
    });
    expect(n).toBe(3);
    expect(coletar).toHaveBeenCalledTimes(3);
    expect(reagendar).toHaveBeenCalledTimes(3);
  });

  it('reagenda mesmo quando a coleta é pulada', async () => {
    const reagendar = vi.fn(async () => {});
    await tick({
      buscarDevidos: async () => ['ep-1'],
      coletar: async () => 'pulado',
      reagendar,
      agora: () => new Date(0),
    });
    expect(reagendar).toHaveBeenCalledWith('ep-1');
  });

  it('uma falha não derruba as demais coletas', async () => {
    const coletar = vi.fn(async (id: string) => {
      if (id === 'ep-2') throw new Error('explodiu');
      return 'coletado' as const;
    });
    const n = await tick({
      buscarDevidos: async () => ['ep-1', 'ep-2', 'ep-3'],
      coletar,
      reagendar: async () => {},
      agora: () => new Date(0),
    });
    expect(n).toBe(2);
  });

  it('respeita o limite de concorrência', async () => {
    let simultaneos = 0;
    let pico = 0;
    const coletar = async () => {
      simultaneos += 1;
      pico = Math.max(pico, simultaneos);
      await new Promise((r) => setTimeout(r, 5));
      simultaneos -= 1;
      return 'coletado' as const;
    };
    await tick({
      buscarDevidos: async () => Array.from({ length: 10 }, (_, i) => `ep-${i}`),
      coletar,
      reagendar: async () => {},
      agora: () => new Date(0),
      concorrencia: 3,
    });
    expect(pico).toBeLessThanOrEqual(3);
  });

  it('devolve zero quando não há endpoint devido', async () => {
    const n = await tick({
      buscarDevidos: async () => [],
      coletar: async () => 'coletado',
      reagendar: async () => {},
      agora: () => new Date(0),
    });
    expect(n).toBe(0);
  });
});
```

- [ ] **Step 2: Rodar e confirmar que falha**

Run: `npx vitest run tests/collector/runner.test.ts`
Expected: FAIL — módulo não encontrado

- [ ] **Step 3: Implementar o runner**

`src/collector/runner.ts`:
```ts
export interface TickDeps {
  buscarDevidos: (agora: Date) => Promise<string[]>;
  coletar: (endpointId: string) => Promise<'coletado' | 'pulado'>;
  reagendar: (endpointId: string) => Promise<void>;
  agora: () => Date;
  concorrencia?: number;
}

/** Executa um ciclo. Devolve quantas coletas terminaram sem exceção. */
export async function tick(deps: TickDeps): Promise<number> {
  const devidos = await deps.buscarDevidos(deps.agora());
  const concorrencia = deps.concorrencia ?? 5;
  let concluidos = 0;
  let indice = 0;

  const trabalhador = async (): Promise<void> => {
    for (;;) {
      const atual = indice;
      indice += 1;
      const id = devidos[atual];
      if (id === undefined) return;

      try {
        await deps.coletar(id);
        concluidos += 1;
      } catch {
        // Falha isolada não pode derrubar o ciclo inteiro.
      }
      await deps.reagendar(id);
    }
  };

  await Promise.all(
    Array.from({ length: Math.min(concorrencia, devidos.length) }, () => trabalhador()),
  );

  return concluidos;
}
```

- [ ] **Step 4: Rodar e confirmar que passa**

Run: `npx vitest run tests/collector/runner.test.ts`
Expected: PASS

- [ ] **Step 5: Escrever o entrypoint**

`src/collector/main.ts`:
```ts
import { criarClienteDb } from '../db/client.js';
import { carregarChave } from '../secrets/crypto.js';
import { createGuardedLookup } from '../net/guarded-lookup.js';
import { createSafeFetch } from '../net/safe-fetch.js';
import { HostRateLimiter } from './rate-limiter.js';
import { collectEndpoint, type ContextoDeColeta } from './collect.js';
import { tick } from './runner.js';
import type { ObservationInsert } from '../db/types.js';

const INTERVALO_TICK_MS = 30_000;

const sql = criarClienteDb(process.env['DATABASE_URL'] ?? '');
const chave = carregarChave();
const safeFetch = createSafeFetch({ lookup: createGuardedLookup() });
const limiter = new HostRateLimiter(60);

const log = (evento: Record<string, unknown>): void => {
  console.log(JSON.stringify({ ts: new Date().toISOString(), ...evento }));
};

const carregarContexto = async (endpointId: string): Promise<ContextoDeColeta | null> => {
  const linhas = await sql<Array<{ api: unknown; endpoint: unknown; credencial: unknown }>>`
    select
      to_jsonb(a) as api,
      to_jsonb(e) as endpoint,
      to_jsonb(c) as credencial
    from endpoints e
    join apis a on a.id = e.api_id
    left join api_credentials c on c.api_id = a.id
    where e.id = ${endpointId}
  `;
  const linha = linhas[0];
  if (!linha) return null;
  return linha as unknown as ContextoDeColeta;
};

const gravarObservacao = async (obs: ObservationInsert): Promise<void> => {
  await sql`insert into observations ${sql(obs as unknown as Record<string, unknown>)}`;
};

const deps = { safeFetch, limiter, chave, carregarContexto, gravarObservacao, log };

const ciclo = async (): Promise<void> => {
  const n = await tick({
    agora: () => new Date(),
    buscarDevidos: async (agora) => {
      const linhas = await sql<Array<{ id: string }>>`
        select id from endpoints
        where fase <> 'pausado' and proxima_coleta_em <= ${agora}
        order by proxima_coleta_em asc
        limit 100
      `;
      return linhas.map((l) => l.id);
    },
    coletar: (id) => collectEndpoint(deps, id),
    reagendar: async (id) => {
      await sql`
        update endpoints
        set proxima_coleta_em = now() + (intervalo_seg || ' seconds')::interval
        where id = ${id}
      `;
    },
  });
  log({ evento: 'ciclo', coletados: n });
};

setInterval(() => {
  void ciclo().catch((erro: unknown) => log({ evento: 'ciclo_falhou', erro: String(erro) }));
}, INTERVALO_TICK_MS);

log({ evento: 'coletor_iniciado', intervalo_ms: INTERVALO_TICK_MS });
```

`Dockerfile`:
```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY dist ./dist
USER node
CMD ["node", "dist/collector/main.js"]
```

- [ ] **Step 6: Rodar a suíte inteira e o typecheck**

```bash
npx vitest run
npm run typecheck
```
Expected: todos os testes passando, zero erro de tipo

- [ ] **Step 7: Commit**

```bash
git add src/collector/runner.ts src/collector/main.ts Dockerfile tests/collector/runner.test.ts
git commit -m "feat(collector): runner com concorrência limitada e entrypoint"
```

---

## Verificação final do plano

Antes de considerar o plano concluído, rodar:

```bash
npx vitest run          # toda a suíte
npm run typecheck       # zero erro
grep -rn "fetch(" src/ --include=*.ts | grep -v "safe-fetch.ts"
```

O último comando deve retornar **vazio**. Qualquer `fetch` fora de `safe-fetch.ts` é uma via de rede que escapou das defesas — é bug de segurança, não questão de estilo.

## Rastreamento com a spec

| Requisito da spec | Task |
|---|---|
| §7.2.1 validar em toda requisição | 3, 4 |
| §7.2.2 pin de IP contra rebinding | 3, 4 |
| §7.2.3 somente https e porta padrão | 4 |
| §7.2.4 redirect revalidado, máx 3 | 6 |
| §7.2.5 decisão sobre IP resolvido | 1, 3 |
| §7.3 timeouts e teto de bytes | 4, 5 |
| §7.4 mensagem de erro padronizada | 2, 13 |
| §7.5 prova de propriedade | 12 |
| §7.6 segredos cifrados, nunca em log | 10, 13 |
| §7.8 teto por host de destino | 11 |
| §7.10 RLS | 9 |
| §5.1 normalização sem valores | 7, 8 |
| §4.1–4.4 modelo de dados | 9 |
| §10.1 critérios de aceite do coletor | 1, 3, 4, 5, 6, 13 |
| §10.2 critérios de aceite da normalização | 8 |

**Lacuna conhecida:** o isolamento de rede em nível de firewall (§7.7) não é código — é configuração de infraestrutura no VPS, feita fora deste plano. Registrar como tarefa de implantação.
