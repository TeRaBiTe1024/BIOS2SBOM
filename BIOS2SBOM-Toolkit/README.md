# BIOS2SBOM Toolkit

Resumo. O BIOS2SBOM Toolkit é uma ferramenta autocontida para geração,
conversão, visualização e auditoria de _Software Bill of Materials_ (SBOM),
com foco em firmware de plataforma (BIOS/UEFI). A ferramenta recebe como
entrada tanto uma imagem de BIOS/UEFI quanto um SBOM já existente, e oferece
quatro operações integradas por uma interface de linha de comando (CLI) e por
uma interface web local: (i) conversão entre os formatos SBOM consolidados na
literatura (CycloneDX, SPDX, SWID e, opcionalmente, CoSWID/uSWID); (ii) geração
de SBOM a partir de uma BIOS; (iii) visualização em múltiplas escalas de
granularidade, exportável como imagens; e (iv) casamento do SBOM contra listas
de revogação e de módulos vulneráveis (por exemplo o `dbx` do UEFI Forum). O
núcleo de conversão, visualização e auditoria depende apenas da biblioteca
padrão do Python. Este documento acompanha o artigo submetido ao Salão de
Ferramentas.

# Estrutura do readme.md

Este README está organizado conforme o modelo de artefatos da SBC. As seções
seguintes descrevem: os selos considerados; as informações básicas de ambiente;
as dependências; as preocupações com segurança; o processo de instalação; um
teste mínimo; os experimentos que reproduzem as reivindicações do artigo; e a
licença. A organização do repositório da ferramenta é a seguinte:

```
BIOS2SBOM-Toolkit/
├── README.md                 este documento
├── LICENSE                   licença (MIT) do código original
├── THIRD_PARTY.md            componentes de terceiros e especificações citadas
├── pyproject.toml            metadados do pacote e pontos de entrada
├── bios2sbom/                pacote Python da ferramenta
│   ├── model.py              modelo canônico (representação intermediária)
│   ├── convert.py            detecção de formato e orquestração da conversão
│   ├── formats/              leitores/escritores por formato
│   │   ├── cyclonedx.py      CycloneDX 1.5 (JSON e XML)
│   │   ├── spdx.py           SPDX 2.3 (JSON e tag-value)
│   │   ├── swid.py           SWID / ISO-IEC 19770-2 (XML)
│   │   ├── coswid.py         CoSWID/uSWID (opcional, via biblioteca uswid)
│   │   └── native.py         árvore nativa do cert-uefi-parser (entrada)
│   ├── firmware.py           geração de SBOM a partir de BIOS/UEFI
│   ├── authenticode.py       Authenticode SHA-256 (opcional, via pefile)
│   ├── revocation.py         casamento contra listas de revogação/known-bad
│   ├── visualize.py          geração de imagens SVG em múltiplas escalas
│   ├── server.py             servidor da interface web (http.server)
│   ├── cli.py                interface de linha de comando
│   └── web/index.html        página única da interface web
├── samples/                  SBOMs e listas de revogação de exemplo
├── tests/                    testes funcionais (executáveis sem pytest)
└── artigo/                   fontes LaTeX do artigo (modelo SBC)
```

# Selos Considerados

Os selos considerados são: **Disponível**, **Funcional**, **Sustentável** e
**Reprodutível**. A ferramenta está publicamente disponível no repositório; as
funcionalidades descritas no artigo podem ser exercitadas pelos revisores por
meio dos experimentos desta seção (selo Funcional); o código é organizado em
módulos documentados, com testes e sem dependências obrigatórias além da
biblioteca padrão (selo Sustentável); e cada reivindicação possui um
procedimento determinístico de reprodução (selo Reprodutível).

# Informações básicas

A ferramenta foi desenvolvida e verificada em Python. O ambiente de execução
mínimo é:

- **Sistema operacional**: Windows 10/11, Linux ou macOS. A verificação de
  referência foi feita em Windows 11 com Python 3.14; a ferramenta requer
  Python 3.10 ou superior.
- **Hardware**: qualquer máquina com 2 GB de RAM e alguns MB de disco é
  suficiente para o núcleo. A geração de SBOM a partir de uma BIOS de 16 MiB
  usa menos de 300 MB de RAM e conclui em poucos segundos com o motor embutido.
- **Software obrigatório**: apenas o interpretador Python (biblioteca padrão).
  Nenhum framework web, banco de dados ou binário externo (por exemplo
  Graphviz) é necessário para as operações de conversão, visualização e
  auditoria.

O núcleo é intencionalmente livre de dependências para maximizar a
reprodutibilidade. Recursos que dependem de bibliotecas de terceiros são
opcionais e degradam de forma controlada quando ausentes (a interface informa
quais recursos estão disponíveis).

# Dependências

O núcleo (conversão CycloneDX/SPDX/SWID, visualização e casamento de revogação)
**não possui dependências além da biblioteca padrão do Python**. Os recursos
opcionais e suas dependências são:

| Recurso opcional | Dependência | Versão de referência | Efeito quando ausente |
| ---------------- | ----------- | -------------------- | --------------------- |
| Parse de BIOS em alta fidelidade | `cert-uefi-parser`, `cert-uefi-support` | 1.0.7 | A ferramenta usa o motor embutido (varredura de imagens PE), de menor granularidade. |
| Authenticode SHA-256 (casamento com `dbx` da Microsoft) | `pefile` | mais recente | Somente o SHA-256 cru é calculado por módulo PE. |
| Codificação binária CoSWID/uSWID | `uswid` | mais recente | CoSWID/uSWID fica indisponível; CycloneDX, SPDX e SWID continuam funcionando. |

Instalação dos extras (opcional):

```bash
pip install ".[firmware]"      # cert-uefi-parser + cert-uefi-support + pefile
pip install ".[coswid]"        # uswid
pip install ".[authenticode]"  # pefile
```

Todos os componentes de terceiros, suas licenças e o que foi adaptado estão
listados em `THIRD_PARTY.md`. As listas de revogação de produção (por exemplo o
`dbx` amd64) são obtidas em <https://uefi.org/revocationlistfile> ou no
repositório `secureboot_objects` do UEFI Forum/Microsoft; a ferramenta inclui
apenas listas sintéticas de autoteste em `samples/`.

# Preocupações com segurança

A ferramenta processa arquivos de firmware e SBOMs fornecidos pelo usuário. As
seguintes considerações são relevantes para os revisores:

- **Nenhum tráfego de rede é gerado pelo núcleo.** A conversão, a visualização
  e a auditoria são estritamente locais. A interface web escuta por padrão em
  `127.0.0.1` (somente máquina local) e não expõe portas externas.
- **Os arquivos de entrada são tratados como dados, não como código.** O parse
  usa apenas leitura de bytes e análise estrutural; nenhum conteúdo do firmware
  ou do SBOM é executado.
- **A interface web grava uploads temporários** no diretório
  `bios2sbom/.uploads/` apenas durante o processamento e os remove em seguida.
  Recomenda-se executar a interface web em conta de usuário sem privilégios.
- **Imagens de BIOS podem conter dados proprietários do fabricante.** Os
  revisores devem usar as amostras fornecidas ou firmware de sua propriedade, e
  não redistribuir imagens de terceiros.

A ferramenta não requer privilégios de administrador e não modifica o sistema
do avaliador.

# Instalação

Pré-requisito: Python 3.10 ou superior no `PATH`.

```bash
# a partir da raiz do repositório
cd BIOS2SBOM Toolkit

# opção A: uso direto, sem instalar (núcleo, sem dependências)
python -m bios2sbom formats

# opção B: instalação como pacote (cria o comando 'bios2sbom')
pip install .
bios2sbom formats
```

Ao final, o comando `python -m bios2sbom formats` (ou `bios2sbom formats`) deve
listar os sete formatos suportados, confirmando que a ferramenta está
operacional.

# Teste mínimo

O teste mínimo converte um SBOM CycloneDX de exemplo para SPDX e, em seguida,
executa a suíte de testes funcionais. Nenhuma dependência externa é necessária.

```bash
cd BIOS2SBOM Toolkit

# 1) conversão CycloneDX -> SPDX (saída no terminal)
python -m bios2sbom convert -i samples/demo.cdx.json -t spdx-json | head -20

# 2) suíte funcional (formatos, firmware embutido, visualização, revogação)
python tests/test_roundtrip.py
```

Resultado esperado: a conversão imprime um documento SPDX 2.3 válido; a suíte
imprime `21 passed, 0 failed`. O tempo total é inferior a cinco segundos.

# Experimentos

Cada reivindicação do artigo possui um procedimento de reprodução. Todos os
comandos são executados a partir do diretório `BIOS2SBOM-Toolkit/`. Os
tempos são de ordem de segundos e o uso de memória é inferior a 300 MB, exceto
onde indicado. O firmware de teste
`lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin` (16 MiB) está na raiz do
repositório principal e é referenciado como `../lnvgy_...bin`.

## Reivindicações #1 — Conversão entre os formatos SBOM da literatura preservando identidade dos componentes

A ferramenta converte entre CycloneDX (JSON/XML), SPDX (JSON/tag-value) e SWID
(XML) por meio de um modelo canônico único, preservando hashes SHA-256, CPE e
package URL dos componentes ao longo da conversão.

```bash
# converte o mesmo SBOM para cada formato de destino
for fmt in cyclonedx-json cyclonedx-xml spdx-json spdx-tv swid; do
  python -m bios2sbom convert -i samples/demo.cdx.json -t $fmt -o out.$fmt
  echo "gerado: out.$fmt"
done

# a suíte confirma que hashes, CPE e pURL sobrevivem ao round-trip
python tests/test_roundtrip.py
```

Resultado esperado: cinco arquivos gerados; a suíte reporta as verificações
`round-trip via <fmt>: both hashes preserved`, `spdx-json: purl preserved` e
`swid: cpe preserved` como `ok`. Tempo: poucos segundos. Recursos: < 100 MB.

## Reivindicações #2 — Geração de SBOM a partir de uma imagem de BIOS/UEFI

A ferramenta gera um SBOM diretamente de uma BIOS. Sem o `cert-uefi-parser`
instalado, o motor embutido (dependência zero) enumera as imagens PE e produz
um SBOM utilizável; com o `cert-uefi-parser`, o parse cobre volumes,
filesystems, arquivos FFS, seções e módulos PE.

```bash
# motor embutido (sem dependências): SBOM CycloneDX a partir da BIOS
python -m bios2sbom generate -i ../lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin \
    --engine builtin -t cyclonedx-json -o fw.cdx.json

# quantos componentes foram identificados
python -c "import json;d=json.load(open('fw.cdx.json'));print(len(d['components']),'componentes')"
```

Resultado esperado: mensagem `built-in scan: 70 PE images` no stderr e
`70 componentes` no stdout, com o hash SHA-256 da imagem completa igual a
`33eabe9a0b67f96a58d107fd97455b35dc17bc75e9516a1c538551de48f14996`. Com o extra
`.[firmware]` instalado, use `--engine cert` para o parse completo. Tempo:
poucos segundos. Recursos: < 300 MB.

## Reivindicações #3 — Visualização em múltiplas escalas exportável como imagens

A ferramenta produz um conjunto de imagens SVG que escala com o SBOM: uma visão
geral, uma imagem detalhada por componente de topo (por exemplo, por volume de
firmware) e um histograma por tipo. As imagens são geradas nativamente, sem
Graphviz.

```bash
# gera as imagens a partir da própria BIOS (detecção automática de firmware)
python -m bios2sbom visualize -i ../lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin \
    -f firmware --engine builtin -o viz
ls viz
```

Resultado esperado: o diretório `viz/` contém `overview.svg`, várias
`scale-NN.svg` e `types.svg` (arquivos SVG válidos, abríveis em qualquer
navegador). As mesmas imagens aparecem na aba **Visualizar** da interface web.
Tempo: poucos segundos.

## Reivindicações #4 — Auditoria contra listas de revogação e de módulos vulneráveis

A ferramenta cruza os hashes SHA-256 do SBOM contra listas de revogação/known-bad
nos formatos texto, JSON e UEFI `EFI_SIGNATURE_LIST` (`.esl`/`.bin`), incluindo
o envelope `EFI_VARIABLE_AUTHENTICATION_2` do `dbx`. O casamento é uma
interseção de conjuntos, sem rede.

```bash
# lista sintética de texto contra um SBOM nativo de exemplo (deve casar 2)
python -m bios2sbom scan -i samples/demo-native.json -l samples/demo-revocation.txt

# lista UEFI EFI_SIGNATURE_LIST sintética (deve casar 1, com signature_owner)
python -m bios2sbom scan -i samples/demo-native.json -l samples/demo-revocation.esl
```

Resultado esperado: o primeiro comando termina com código de saída 1 e reporta
`2 match(es)`; o segundo reporta `1 match(es)` e preserva o `signature_owner`. O
código de saída 0 indica ausência de correspondência; 1 indica pelo menos uma
correspondência. Tempo: instantâneo.

## Interface web (todas as reivindicações)

```bash
python -m bios2sbom serve
# abre http://127.0.0.1:8765/ no navegador
```

A interface permite carregar uma BIOS ou um SBOM, escolher a operação
(Converter, Visualizar, Auditar), baixar o resultado convertido, visualizar as
imagens em múltiplas escalas e enviar listas de revogação. O rodapé indica
quais recursos opcionais estão disponíveis no ambiente.

# LICENSE

O código original do BIOS2SBOM Toolkit é distribuído sob a licença **MIT**
(ver `LICENSE`). Componentes de terceiros reutilizados ou adaptados mantêm suas
licenças de origem, listadas em `THIRD_PARTY.md` (cert-uefi-parser sob licença
BSD (SEI)-style; `uswid` sob LGPL-2.1-or-later; `pefile` sob MIT; rotina
Authenticode adaptada do `secureboot_objects` sob BSD-2-Clause-Patent).
