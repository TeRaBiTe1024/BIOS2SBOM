# Registro de mudanças

Todas as mudanças relevantes da ferramenta são registradas aqui. O formato
segue a ideia geral do [Keep a Changelog](https://keepachangelog.com/pt-BR/).

## 1.2.1 (2026-07-24)

### Adicionado

- **Reprodutibilidade da alta fidelidade** a partir do repositório público:
  `patches/cert-uefi-parser-fixes.patch` (duas correções de uma linha no parser
  da CERT/SEI, necessárias para a geração de SBOM) e um `Dockerfile` que instala
  o parser a partir do fonte do GitHub, aplica o patch e habilita `--engine
  cert`. Verificado reproduzindo os números do artigo (Lenovo 325, Intel 99 e
  65 artefatos). O pacote `cert-uefi-parser` do PyPI é uma build antiga e
  incompleta; o extra `.[firmware]` passou a apontar para o fonte do GitHub.

### Corrigido

- **Aceitar saída do parser com código de retorno não-zero.** O parser da
  CERT/SEI pode terminar com código 1 após registrar falhas não-fatais de
  descompressão por seção (por exemplo, nas imagens Intel) e ainda assim emitir
  um SBOM válido. O `firmware.py` passou a aceitar a saída quando ela começa
  como JSON, tratando como falha apenas uma saída vazia ou não-JSON.
- **Tolerância a BOM (UTF-8) na entrada**. Um SBOM ou árvore nativa gravado com
  BOM (por exemplo, pela redireção `>` do PowerShell no Windows) fazia o
  `json.loads`/parse XML falhar com "Unexpected UTF-8 BOM". O `convert.load`
  passou a remover um BOM inicial, de modo que arquivos gerados em qualquer
  shell são lidos. Suíte: 38 verificações.

- **Exportação e leitura CoSWID/uSWID com o `uswid` recente (0.6.x)**. O escritor
  não fornecia `software_version` nem uma entidade (`tagCreator`) por componente,
  campos que as versões atuais do `uswid` exigem, o que fazia `convert -t coswid`
  falhar com "uswid is installed but its save API could not be used". Agora cada
  componente recebe uma versão neutra (`0`) quando não tem uma e a entidade
  `UFAM/ICOMP`. O leitor passou a iterar o container diretamente (as versões
  atuais não expõem mais `.components`) e a normalizar o nome do algoritmo
  (`sha256` para `SHA-256`), de modo que o round-trip CoSWID preserva os hashes
  (teste incluído quando o `uswid` está presente).

## 1.2.0 (2026-07-20)

### Adicionado

- **Orientação horizontal na visualização** (`visualize --orient horizontal`):
  as imagens de árvore (visão geral e detalhes por escala) podem ser emitidas
  com a profundidade em linhas e os irmãos lado a lado, produzindo uma imagem
  larga e baixa, útil para impressão e para figuras de artigo. O layout
  vertical continua sendo o padrão. A opção está disponível na CLI
  (`--orient {vertical,horizontal}`) e nas funções `visualize.render` e
  `visualize.write_images` (parâmetro `orient`). A figura de visão geral do
  artigo passou a usar essa orientação. Suíte de testes: 36 verificações.

## 1.1.0 (2026-07-15)

### Adicionado

- **Amostra de firmware sintética autossuficiente** (`samples/demo-firmware.bin`,
  64 KiB), gerada de forma determinística por `samples/make_demo_firmware.py`.
  A imagem contém seis módulos PE sintéticos e permite reproduzir todos os
  experimentos de geração, visualização e auditoria sem nenhum arquivo externo
  à pasta da ferramenta.
- **Listas known-bad de demonstração inspiradas em bootkits reais**
  (`samples/demo-bootkits.txt` e `samples/demo-bootkits.json`). Três módulos da
  amostra sintética são marcados com metadados de vulnerabilidades UEFI reais e
  publicamente documentadas (CVE-2022-21894 explorada pelo bootkit BlackLotus,
  CVE-2022-3430 em firmware Lenovo e CVE-2023-40238 da família LogoFAIL). Os
  hashes são de módulos sintéticos e inofensivos; apenas os metadados citam
  incidentes reais.
- **Inferência de nome de módulo no motor embutido**: o scanner de imagens PE
  agora recupera o nome de build do módulo a partir do caminho PDB embarcado
  (prática comum em módulos DXE/PEI reais), gravado na propriedade
  `uefi:pdb-name`. SBOMs e mapas de contaminação passam a exibir nomes como
  `NvramCfgDxe` em vez de apenas `PE@0x...`.
- **Tipo de hash no relatório de auditoria**: cada correspondência do `scan`
  informa `hash_kind` (`raw` ou `authenticode`), permitindo distinguir um
  casamento com o SHA-256 bruto do módulo de um casamento com o hash
  Authenticode usado pelo `dbx` da Microsoft. O valor Authenticode também é
  preservado na propriedade `uefi:authenticode-sha256` do componente.
- **Resumo por severidade**: o relatório do `scan` inclui o campo
  `matches_by_severity` e a CLI imprime o resumo (por exemplo
  `critical: 1, high: 2`) ao final da auditoria.
- **Flag `--version`** na CLI.
- Nove novas verificações na suíte funcional (total: 35), cobrindo a amostra
  sintética, a inferência de nomes, o `hash_kind`, o resumo por severidade e a
  formatação do `signature_owner`.

### Alterado

- **Uploads da interface web** agora são gravados em arquivos únicos no
  diretório temporário do sistema (`tempfile.mkstemp`), e não mais em
  `bios2sbom/.uploads/` dentro do pacote. Isso permite executar o servidor com
  o pacote instalado em local somente leitura e elimina colisões de nome entre
  requisições concorrentes. A extensão original da lista de revogação é
  preservada, pois o leitor de listas despacha por extensão.
- **`signature_owner`** das listas `EFI_SIGNATURE_LIST` agora é emitido como
  GUID canônico (`8be4df61-93ca-11d2-aa0d-00e098032b8c`) em vez de bytes crus
  em hexadecimal.
- A interface web mostra o tipo de hash casado na tabela de correspondências.
- Os cartões de imagem da interface web deixaram de repetir o título que o
  próprio SVG já embute; a barra do cartão agora traz apenas o link de download
  nomeado (por exemplo `baixar contamination.svg`).
- URL do repositório em `pyproject.toml` corrigida para o projeto upstream
  (`cmu-sei/cert-uefi-parser`).

### Corrigido

- O comando de instalação documentado no README usava `cd BIOS2SBOM Toolkit`
  (com espaço); o diretório correto é `BIOS2SBOM-Toolkit`.

## 1.0.0

- Versão inicial: conversão entre CycloneDX 1.5, SPDX 2.3, SWID e CoSWID/uSWID
  por meio de um modelo canônico; geração de SBOM a partir de BIOS/UEFI (motor
  cert-uefi-parser ou scanner PE embutido); visualização SVG em múltiplas
  escalas; auditoria contra listas de revogação e known-bad (TXT/JSON/ESL,
  incluindo o envelope do `dbx`); CLI e interface web local sem dependências
  além da biblioteca padrão do Python.
