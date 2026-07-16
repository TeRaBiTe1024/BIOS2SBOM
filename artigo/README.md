# Artigo (Salão de Ferramentas)

Fontes LaTeX do artigo que acompanha o BIOS2SBOM Toolkit, no modelo SBC.

## Arquivos

- `bios2sbom-toolkit.tex`: texto do artigo.
- `refs.bib`: referências.
- `sbc-template.sty`, `sbc.bst`, `caption2.sty`: arquivos do modelo SBC.
- `figuras/ui-web.png`: captura da interface web ao final da auditoria da
  amostra sintética contra a lista known-bad (aba Revogação, com o mapa de
  contaminação e a tabela de correspondências).
- `figuras/viz-fw.pdf`: visão geral de um SBOM de firmware, gerada pela
  ferramenta (fonte em `figuras/viz-fw.dot`).
- `figuras/contamination.pdf`: mapa de contaminação do cenário de auditoria
  com a amostra sintética (fonte em `figuras/contamination.dot`).
- `bios2sbom-toolkit.pdf`: versão compilada.

## Compilação

Com uma instalação local de LaTeX:

```bash
pdflatex bios2sbom-toolkit
bibtex   bios2sbom-toolkit
pdflatex bios2sbom-toolkit
pdflatex bios2sbom-toolkit
```

Ou usando um contêiner TeX Live, sem instalar LaTeX no host:

```bash
docker run --rm -v "$PWD:/w" -w /w texlive/texlive:latest bash -lc \
  "pdflatex bios2sbom-toolkit && bibtex bios2sbom-toolkit && \
   pdflatex bios2sbom-toolkit && pdflatex bios2sbom-toolkit"
```

## Regeneração das figuras

As figuras de estrutura são emitidas pela própria ferramenta. O mapa de
contaminação usa apenas arquivos da pasta `BIOS2SBOM-Toolkit/`; a visão geral
publicada (`viz-fw.pdf`) foi produzida sobre uma imagem real de atualização de
BIOS Lenovo (download público do fabricante), mas o mesmo comando funciona com
qualquer BIOS, inclusive a amostra sintética. A partir daquela pasta:

```bash
# visão geral em múltiplas escalas (overview.dot); troque o -i pela BIOS desejada
python -m bios2sbom visualize -i samples/demo-firmware.bin \
    -f firmware --engine builtin -o /tmp/viz
cp /tmp/viz/overview.dot artigo/figuras/viz-fw.dot

# mapa de contaminação do cenário de auditoria (contamination.dot + .svg)
python -m bios2sbom scan -i samples/demo-firmware.bin -f firmware \
    --engine builtin -l samples/demo-bootkits.txt --viz-out /tmp/contam
cp /tmp/contam/contamination.dot artigo/figuras/contamination.dot
```

Para converter em PDF, qualquer um dos caminhos serve: Graphviz
(`dot -Tpdf figuras/contamination.dot -o figuras/contamination.pdf`) ou a
impressão do SVG emitido pela ferramenta em um navegador (o SVG de
`--viz-out` é idêntico ao exibido na interface web).

A captura da interface web (`ui-web.png`) é obtida iniciando
`bios2sbom serve`, abrindo a aba Revogação, enviando
`samples/demo-firmware.bin` como arquivo e `samples/demo-bootkits.txt` como
lista, executando a auditoria e fotografando a página com o resultado (mapa de
contaminação e tabela de correspondências visíveis). Qualquer navegador serve;
a captura publicada usou uma janela de 1240 pixels de largura.
