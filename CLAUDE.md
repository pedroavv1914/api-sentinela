# Sentinela — regras do projeto

Monitor de APIs que aprende o comportamento normal de cada endpoint e detecta
mudanças de contrato. Este repositório contém, por ora, apenas o coletor.

## Regras invioláveis

- TypeScript `strict: true`. Nenhum `any` em código de produção.
- Somente métodos `GET` e `HEAD`.
- **Nenhum `fetch` fora de `src/net/safe-fetch.ts`.** Toda rede passa por lá.
- Somente `https:` em produção. A lista de protocolos é injetada; default `['https:']`.
- Validação de destino em toda requisição, nunca só no cadastro.
- Conexão sempre no IP resolvido e validado; hostname só em `Host` e SNI.
- Toda falha de destino chega ao usuário como `não foi possível acessar o destino`.
- Credencial de terceiro nunca em log, mensagem de erro ou retorno de API.
- Corpo de resposta nunca persistido bruto — apenas o shape sem valores.

## Processo

- Test-first, sem exceção: teste falhando → rodar e ver falhar → implementar o
  mínimo → rodar e ver passar → commit.
- Nunca implemente além do escopo da tarefa atual.
- Nunca altere um teste para fazê-lo passar. Se o teste parece errado, pare e
  pergunte.

## Comandos

- `npx vitest run` — suíte completa
- `npm run typecheck` — checagem de tipos
- `grep -rn "fetch(" src/ --include=*.ts | grep -v "safe-fetch.ts"` — precisa
  retornar vazio