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
├── CHANGELOG.md              registro de mudanças por versão
├── LICENSE                   licença (MIT) do código original
├── THIRD_PARTY.md            componentes de terceiros e especificações citadas
├── pyproject.toml            metadados do pacote e pontos de entrada
├── Dockerfile                imagem pronta para a alta fidelidade (parser CERT/SEI)
├── patches/                  correções de uma linha aplicadas ao parser de terceiros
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
├── samples/                  amostras: SBOMs, firmware sintético e listas
│   ├── demo.cdx.json         SBOM CycloneDX de exemplo
│   ├── demo-native.json      árvore nativa (cert-uefi-parser) de exemplo
│   ├── demo-revocation.*     listas sintéticas de autoteste (txt/json/esl)
│   ├── demo-firmware.bin     imagem de BIOS sintética (determinística, 64 KiB)
│   ├── demo-bootkits.txt     lista known-bad inspirada em bootkits reais
│   ├── demo-bootkits.json    a mesma lista, com URLs de advisories
│   └── make_demo_firmware.py gerador determinístico dos três arquivos acima
└── tests/                    testes funcionais (executáveis sem pytest)
```

O histórico de melhorias da ferramenta, versão a versão, está em
`CHANGELOG.md`.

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
| Parse de BIOS em alta fidelidade | `cert-uefi-parser` (fonte do GitHub) + `cert-uefi-support` | GitHub | A ferramenta usa o motor embutido (varredura de imagens PE), de menor granularidade. Requer o patch de `patches/`; a forma pronta é o `Dockerfile` (ver a nota ao fim da seção Experimentos). |
| Authenticode SHA-256 (casamento com `dbx` da Microsoft) | `pefile` | mais recente | Somente o SHA-256 cru é calculado por módulo PE. |
| Codificação binária CoSWID/uSWID | `uswid` | mais recente | CoSWID/uSWID fica indisponível; CycloneDX, SPDX e SWID continuam funcionando. |

Instalação dos extras (opcional):

```bash
pip install ".[coswid]"        # uswid (CoSWID/uSWID)
pip install ".[authenticode]"  # pefile (Authenticode)
# alta fidelidade (parser da CERT/SEI): ver "Nota sobre a alta fidelidade" —
# usa o fonte do GitHub + patch; a forma reproduzivel e o Dockerfile.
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
- **A interface web grava uploads temporários** em arquivos de nome único no
  diretório temporário do sistema (via `tempfile.mkstemp`) apenas durante o
  processamento e os remove em seguida; nada é gravado dentro do pacote, o que
  também permite executá-la com o pacote instalado em local somente leitura.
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
cd BIOS2SBOM-Toolkit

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
cd BIOS2SBOM-Toolkit

# 1) conversão CycloneDX -> SPDX (saída no terminal)
python -m bios2sbom convert -i samples/demo.cdx.json -t spdx-json | head -20

# 2) suíte funcional (formatos, firmware embutido, visualização, revogação)
python tests/test_roundtrip.py
```

Resultado esperado: a conversão imprime um documento SPDX 2.3 válido; a suíte
imprime `38 passed, 0 failed`. O tempo total é inferior a cinco segundos.

# Experimentos

Cada reivindicação do artigo possui um procedimento de reprodução. Todos os
comandos são executados a partir do diretório `BIOS2SBOM-Toolkit/` e usam
apenas arquivos contidos nesta pasta, de modo que ela é autossuficiente. Os
tempos são de ordem de segundos e o uso de memória é inferior a 300 MB, exceto
onde indicado.

O firmware de teste padrão é a amostra sintética `samples/demo-firmware.bin`
(64 KiB, seis módulos PE), gerada de forma determinística por
`python samples/make_demo_firmware.py`; seu SHA-256 é
`9ea57166ba1aebc7ae91c25151ba65a5e9c17de7295700e1c0e79fa5c5f4060c`. Quem quiser
repetir os experimentos em firmware real pode usar qualquer imagem de BIOS de
sua posse (a verificação de referência do artigo usou a atualização pública
Lenovo `lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin`, de 16 MiB); esse passo é
opcional e não é necessário para reproduzir as reivindicações.

## Reivindicação #1: Conversão entre os formatos SBOM da literatura preservando identidade dos componentes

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

## Reivindicação #2: Geração de SBOM a partir de uma imagem de BIOS/UEFI

A ferramenta gera um SBOM diretamente de uma BIOS. Sem o `cert-uefi-parser`
instalado, o motor embutido (dependência zero) enumera as imagens PE e produz
um SBOM utilizável; com o `cert-uefi-parser`, o parse cobre volumes,
filesystems, arquivos FFS, seções e módulos PE.

```bash
# motor embutido (sem dependências): SBOM CycloneDX a partir da BIOS sintética
python -m bios2sbom generate -i samples/demo-firmware.bin \
    --engine builtin -t cyclonedx-json -o fw.cdx.json

# quantos componentes foram identificados
python -c "import json;d=json.load(open('fw.cdx.json'));print(len(d['components']),'componentes')"
```

Resultado esperado: mensagem `built-in scan: 6 PE images` no stderr e
`6 componentes` no stdout. Os módulos aparecem com seus nomes de build
(`CoreDxe`, `BootMgrShim`, `NvramCfgDxe`, `LogoRenderDxe`, `UsbCoreDxe`,
`NetworkStackDxe`), recuperados do caminho PDB embarcado em cada PE. Com o
parser da CERT/SEI disponível (ver a "Nota sobre a alta fidelidade" ao fim
desta seção), use `--engine cert` para o parse estrutural completo em firmware
real. Como referência de escala: na imagem Lenovo de 16 MiB citada no
artigo, o motor embutido identifica 70 imagens PE (hash da imagem completa
`33eabe9a0b67f96a58d107fd97455b35dc17bc75e9516a1c538551de48f14996`). Tempo:
poucos segundos. Recursos: < 300 MB.

## Reivindicação #3: Visualização em múltiplas escalas exportável como imagens

A ferramenta produz um conjunto de imagens SVG que escala com o SBOM: uma visão
geral, uma imagem detalhada por componente de topo (por exemplo, por volume de
firmware) e um histograma por tipo. As imagens são geradas nativamente, sem
Graphviz.

```bash
# gera as imagens a partir da própria BIOS (detecção automática de firmware)
python -m bios2sbom visualize -i samples/demo-firmware.bin \
    -f firmware --engine builtin -o viz
ls viz
```

Resultado esperado: o diretório `viz/` contém `overview.svg`, várias
`scale-NN.svg` e `types.svg` (arquivos SVG válidos, abríveis em qualquer
navegador). As mesmas imagens aparecem na aba **Visualizar** da interface web.
Tempo: poucos segundos.

Por padrão as árvores são desenhadas na vertical (profundidade em colunas,
imagem alta). Com `--orient horizontal` a profundidade fica em linhas e os
irmãos lado a lado, produzindo uma imagem larga e baixa, mais adequada para
impressão e para figuras de artigo:

```bash
python -m bios2sbom visualize -i samples/demo-firmware.bin \
    -f firmware --engine builtin -o viz --orient horizontal
```

## Reivindicação #4: Auditoria contra listas de revogação e de módulos vulneráveis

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
`2 match(es)`; o segundo reporta `1 match(es)` e preserva o `signature_owner`
como GUID canônico. O código de saída 0 indica ausência de correspondência; 1
indica pelo menos uma correspondência. Tempo: instantâneo.

### Cenário completo: BIOS com módulos vulneráveis e mapa de contaminação

O cenário abaixo reproduz, de ponta a ponta, a auditoria ilustrada no artigo:
a BIOS sintética contém três módulos marcados na lista known-bad
`samples/demo-bootkits.txt`, cujos metadados (CVE, severidade e descrição)
vêm de vulnerabilidades UEFI reais e publicamente documentadas, exploradas por
bootkits: CVE-2022-21894 (Baton Drop, explorada pelo BlackLotus),
CVE-2022-3430 (desativação de Secure Boot via variável NVRAM em firmware
Lenovo) e CVE-2023-40238 (família LogoFAIL). Os hashes listados são de módulos
sintéticos e inofensivos; nenhum código malicioso ou vulnerável acompanha a
ferramenta.

```bash
# 1) gera o SBOM da BIOS sintética
python -m bios2sbom generate -i samples/demo-firmware.bin \
    --engine builtin -t cyclonedx-json -o fw.cdx.json

# 2) cruza o SBOM com a lista known-bad e grava o mapa de contaminação
python -m bios2sbom scan -i fw.cdx.json -l samples/demo-bootkits.txt \
    --viz-out contaminacao/
```

Resultado esperado: `3 match(es)` com o resumo `by severity: critical: 1,
high: 2` no stderr; o relatório JSON no stdout identifica `BootMgrShim`,
`NvramCfgDxe` e `LogoRenderDxe`, cada um com `hash_kind`, CVE, severidade e
descrição; e o diretório `contaminacao/` recebe `contamination.svg` (módulos
afetados em vermelho, contêineres no caminho até a raiz em laranja) e
`contamination.dot`. A variante `samples/demo-bootkits.json` produz as mesmas
três correspondências e acrescenta a URL do advisory de cada vulnerabilidade.

## Interface web (todas as reivindicações)

```bash
python -m bios2sbom serve
# abre http://127.0.0.1:8765/ no navegador
```

A interface permite carregar uma BIOS ou um SBOM, escolher a operação
(Converter, Visualizar, Revogação), baixar o resultado convertido, visualizar
as imagens em múltiplas escalas e enviar listas de revogação. Na aba Revogação,
o resultado traz o mapa de contaminação embutido e a tabela de correspondências
com o módulo afetado, o hash casado (e o tipo de casamento) e o CVE com a
severidade. O rodapé indica quais recursos opcionais estão disponíveis no
ambiente.

## Reprodução da avaliação do artigo (Seção 4): firmware real

As reivindicações acima usam apenas a amostra sintética e são autossuficientes.
A avaliação da Seção 4 do artigo (Tabela 1 e tempos) usa, além dela, quatro
imagens de firmware **reais**, o `dbx` oficial da Microsoft e o parser de alta
fidelidade. Esses materiais são externos e **não acompanham o repositório**, de
modo que este experimento é opcional.

### Corpus e como obtê-lo

| Imagem (ano), tamanho | Origem |
| --------------------- | ------ |
| Gigabyte GA-P35-DS3R F5 (2007), 1 MiB | VOGONS Vintage Driver Library, `fileid=1201` |
| Intel D945GCLF (2008), 1,3 MiB | VOGONS, `fileid=1209` |
| Intel DG35EC (2008), 0,9 MiB | VOGONS, `fileid=1208` |
| Lenovo ThinkSystem 2.52, 16 MiB | download público do fabricante (`lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin`) |
| Amostra sintética, 64 KiB | `samples/demo-firmware.bin` (neste repositório) |

Os arquivos da VOGONS (<https://vogonsdrivers.com/index.php?catid=31>) são
baixados usando a página da categoria como *referer*, por exemplo:

```bash
curl -sL -e "https://vogonsdrivers.com/index.php?catid=31" \
    -o intel-d945gclf.zip "https://vogonsdrivers.com/files/downloader.php?fileid=1209"
```

O `DBXUpdate-amd64.bin` (dbx oficial amd64) vem de
<https://uefi.org/revocationlistfile> ou do repositório `secureboot_objects`.

### Comandos (por imagem)

```bash
# para cada imagem real: motor embutido + auditoria contra o dbx oficial
python -m bios2sbom generate -i <imagem> --engine builtin -t cyclonedx-json -o out.cdx.json
python -m bios2sbom scan     -i out.cdx.json -l DBXUpdate-amd64.bin

# alta fidelidade (requer o cert-uefi-parser; ver a nota abaixo)
python -m bios2sbom generate -i <imagem> --engine cert -t cyclonedx-json -o hifi.cdx.json
```

A última linha da tabela (amostra sintética contra a lista *known-bad*) é o
cenário já reproduzido na Reivindicação #4.

### Resultado esperado (Tabela 1 do artigo)

| Imagem | PE (nomeados) | Alta fidelidade | Casamentos |
| ------ | ------------- | --------------- | ---------- |
| Gigabyte GA-P35-DS3R | 2 (2, ambos `MEMINIT`) | 0 (Award, sem volume UEFI) | 0 |
| Intel D945GCLF | 17 (0) | 99 artefatos, 7 classes | 0 |
| Intel DG35EC | 19 (0) | 65 artefatos, 6 classes | 0 |
| Lenovo 16 MiB | 70 (69) | 325 artefatos, 7 classes | 0 de 431 entradas do dbx |
| Amostra sintética | 6 (6) | 2 (apenas o volume) | 3 de 3 (código de saída 1) |

Tempos: o motor embutido conclui em menos de 0,3 s por imagem; a alta fidelidade
leva de 0,7 a 2,5 s (2,5 s na imagem de 16 MiB), incluída a inicialização do
contêiner. A auditoria contra o `dbx` não retorna correspondência em nenhuma
imagem real, o resultado esperado para firmware de fabricante em canal oficial.

### Nota sobre a alta fidelidade (parser da CERT/SEI)

Sem o parser da CERT/SEI, a ferramenta usa o motor embutido; com ele, o
`--engine cert` reconstrói a árvore completa. O parser precisa do fonte oficial
no **GitHub** (o pacote `cert-uefi-parser` no PyPI é uma build antiga e
incompleta) e de **duas correções de uma linha** para gerar SBOM, reunidas em
`patches/cert-uefi-parser-fixes.patch`: (1) remove um `raise` de depuração que
tornava fatal a falha de descompressão de uma única seção (aborta o SBOM
inteiro), necessário para as imagens `.BIO` da Intel; e (2) alinha o campo
`sbom_fields` (`hash` para `fshash`), sem o qual a emissão do SBOM levanta
`AttributeError`.

A forma reproduzível de ter tudo pronto é o `Dockerfile` deste repositório, que
instala o `cert-uefi-support` (wheel Linux, sem compilador), clona o parser do
GitHub e aplica o patch:

```bash
docker build -t bios2sbom-hifi .
docker run --rm -v "$PWD:/work" bios2sbom-hifi \
    generate -i /work/<imagem> --engine cert -t cyclonedx-json -o /work/hifi.cdx.json
```

Para instalar no host (Linux/macOS, ou Windows com o *C++ Build Tools*):

```bash
pip install cert-uefi-support pefile
pip install "git+https://github.com/cmu-sei/cert-uefi-parser"
SITE=$(python -c "import uefi_parser,os;print(os.path.dirname(os.path.dirname(uefi_parser.__file__)))")
patch -p1 -d "$SITE" < patches/cert-uefi-parser-fixes.patch
```

Em duas seções de cada placa Intel, uma variante de compressão específica da
Intel não é decodificada pelo parser; elas são registradas como blocos opacos e
o parse prossegue com o resto da árvore. As BIOS legadas anteriores ao UEFI
(Award/AMI de 1996 a 2004) e o ROM de GPU NVIDIA foram testados, mas ficam fora
do escopo da avaliação do artigo (sem volumes UEFI).

# LICENSE

O código original do BIOS2SBOM Toolkit é distribuído sob a licença **MIT**
(ver `LICENSE`). Componentes de terceiros reutilizados ou adaptados mantêm suas
licenças de origem, listadas em `THIRD_PARTY.md` (cert-uefi-parser sob licença
BSD (SEI)-style; `uswid` sob LGPL-2.1-or-later; `pefile` sob MIT; rotina
Authenticode adaptada do `secureboot_objects` sob BSD-2-Clause-Patent).
