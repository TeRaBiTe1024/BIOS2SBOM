# Registro de mudanças

Todas as mudanças relevantes da ferramenta são registradas aqui. O formato
segue a ideia geral do [Keep a Changelog](https://keepachangelog.com/pt-BR/).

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
