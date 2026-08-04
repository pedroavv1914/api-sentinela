# Sentinela

Monitor de APIs que aprende o comportamento normal de cada endpoint e detecta
mudanças de contrato. Este repositório contém, por ora, apenas o coletor.

As regras de desenvolvimento estão em [CLAUDE.md](CLAUDE.md); o plano do coletor
em [docs/superpowers/plans/](docs/superpowers/plans/).

## Nota de arquitetura: por que o pin de IP resolve mais do que rebinding

O coletor **nunca valida a string do hostname**. Ele valida o endereço que o
resolver devolveu e conecta exatamente nele — o hostname sobrevive apenas no
header `Host` e no SNI.

A consequência é que não existe janela entre *o que foi validado* e *onde a
conexão foi aberta*. Se `010.0.0.1` for resolvido como `8.0.0.1`, classificamos
e conectamos em `8.0.0.1`, que é um host público de verdade; se for resolvido
como `10.0.0.1`, o classificador bloqueia. Em nenhum dos dois casos a ambiguidade
da notação vira acesso indevido.

Por isso o pin de IP não resolve só DNS rebinding: ele fecha toda a família de
diferencial de parser, em que dois componentes leem o mesmo texto de formas
diferentes. Um check de string no hostname seria defesa em profundidade no
máximo — e, no caso do `new URL()`, nem isso, já que o parser WHATWG canonicaliza
o host antes de qualquer código nosso rodar.

O [classificador de IP](src/net/ip-classifier.ts) mesmo assim recusa notação IPv4
não canônica (octal, hexadecimal, inteiro longo). Não é redundância inútil: ele é
a única fonte de verdade sobre "este endereço pode ser acessado" e é chamado de
mais de um lugar, então falha fechado independentemente de quem o chama.
