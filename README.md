# ThreatCheck

ThreatCheck e uma extensao WebExtension para Firefox criada para o Roteiro 3. Ela monitora, localmente, vetores comuns de rastreamento e violacao de privacidade durante a navegacao.

## Funcionalidades

- Lista conexoes de terceira parte feitas pela pagina atual, incluindo dominio externo e tipo de recurso carregado.
- Classifica cookies como primeira parte ou terceira parte, sessao ou persistente, e exibe flags relevantes.
- Detecta uso de `localStorage`, `sessionStorage` e IndexedDB, exibindo chaves, tamanhos e dominios responsaveis.
- Monitora chamadas associadas a browser fingerprinting:
  - Canvas: `toDataURL`, `getImageData`
  - WebGL: `getParameter`
  - AudioContext: `createOscillator`, `createDynamicsCompressor`
- Identifica possiveis eventos de hijacking/hooking:
  - scripts externos inseridos no DOM
  - scripts de terceira parte com nomes associados a rastreamento
  - redirecionamentos cross-site da navegacao principal
- Aponta possiveis tentativas de cookie syncing por URLs de terceira parte com padroes de troca de identificadores.
- Calcula um Privacy Score de 0 a 100 para a pagina atual.

## Instalacao no Firefox

1. Abra `about:debugging#/runtime/this-firefox`.
2. Clique em `Carregar extensao temporaria`.
3. Selecione o arquivo `manifest.json` deste diretorio.
4. Acesse um site e clique no icone da extensao para visualizar o relatorio.

## Estrutura

```text
ThreatCheck/
  manifest.json
  src/
    background.js   # coleta rede, cookies, redirecionamentos e consolida relatorio
    content.js      # injeta hooks e coleta snapshots de storage
    injected.js     # roda no contexto da pagina para observar APIs nativas
  popup/
    popup.html
    popup.css
    popup.js        # interface do relatorio
```

## Metodologia do Privacy Score

O score comeca em 100 pontos. Cada vetor observado aplica penalidades limitadas por categoria:

| Categoria | Penalidade maxima | Regra |
| --- | ---: | --- |
| Dominios de terceira parte | 25 | 3 pontos por dominio externo unico |
| Cookies de terceira parte | 15 | 4 pontos por cookie |
| Cookies persistentes | 10 | 2 pontos por cookie |
| Web Storage e IndexedDB | 15 | 2 pontos por chave ou banco observado |
| Fingerprinting | 20 | 7 pontos por API/metodo observado |
| Cookie syncing | 10 | 5 pontos por URL suspeita |
| Hijacking/hooking | 15 | 5 pontos por evento suspeito |
| Supercookies | 10 | 5 pontos por evidencia |

Classificacao:

- `75-100`: baixo risco
- `50-74`: risco moderado
- `0-49`: alto risco

A metodologia prioriza sinais observaveis pelo navegador sem enviar dados para servidores externos. A pontuacao e heuristica: ela indica exposicao a rastreamento e comportamento suspeito, nao uma prova definitiva de malware.

## Privacidade da extensao

Todos os dados sao processados localmente e mantidos em memoria por aba. A extensao nao envia telemetria, historico, cookies ou dados de storage para terceiros. Por isso, o `manifest.json` declara `browser_specific_settings.gecko.data_collection_permissions.required` como `none`.

## Limitacoes conhecidas

- A deteccao de supercookies HSTS/ETag e limitada pelo modelo de permissoes da WebExtension. A extensao reserva a categoria no score e exibe evidencias quando observaveis, mas HSTS e cache validators nem sempre ficam disponiveis diretamente para a extensao.
- A classificacao de dominio registravel usa uma lista curta para alguns sufixos compostos comuns, sem embutir a Public Suffix List completa.
- Cookie syncing, hijacking e scripts suspeitos sao detectados por heuristicas de URL e comportamento. A analise deve ser interpretada como indicio.
