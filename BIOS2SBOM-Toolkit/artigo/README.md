# Artigo (Salão de Ferramentas)

Fontes LaTeX do artigo que acompanha o BIOS2SBOM Toolkit, no modelo SBC.

## Arquivos

- `bios2sbom-toolkit.tex` — texto do artigo.
- `refs.bib` — referências.
- `sbc-template.sty`, `sbc.bst`, `caption2.sty` — arquivos do modelo SBC.
- `figuras/ui-web.png` — captura da interface web (operação de visualização).
- `figuras/viz-fw.pdf` — visão geral de um SBOM de firmware, gerada pela
  ferramenta (fonte em `figuras/viz-fw.dot`).
- `bios2sbom-toolkit.pdf` — versão compilada (9 páginas).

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

A figura da estrutura do SBOM é emitida pela própria ferramenta em Graphviz DOT
e renderizada para PDF:

```bash
python -m bios2sbom visualize -i ../../lnvgy_fw_uefi_pse144o-2.52_anyos_32-64.bin \
    -f firmware --engine builtin -o /tmp/viz
cp /tmp/viz/overview.dot figuras/viz-fw.dot
dot -Tpdf figuras/viz-fw.dot -o figuras/viz-fw.pdf     # requer Graphviz
```

A captura da interface web é obtida iniciando `bios2sbom serve` e fotografando a
tela após a operação de visualização.
