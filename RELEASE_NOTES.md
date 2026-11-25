Release Notes - v26.48.003

Abaixo estão as notas de atualização para a versão v26.48.003. Esta versão tem como objetivo simplificar a captura de saída de contêineres no monitor Docker, eliminando a dependência do parâmetro `demux` na leitura de logs. A mudança previne comportamentos inesperados no fluxo de processamento de streams e reforça a estabilidade do serviço com a expansão da suíte de testes automatizados e atualização da documentação técnica.

## 🚀 Features
*(Nenhuma alteração desta categoria nesta versão)*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
* **Monitor / Docker Watcher:** Remoção do parâmetro `demux` na chamada do método `container.logs`, unificando a leitura dos streams de stdout e stderr em um único fluxo contínuo. A utilização anterior de demultiplexação introduzia complexidade desnecessária e potenciais falhas no tratamento de tuplas de saída durante a captura de logs pelo watcher. Com essa refatoração, o fluxo de consumo de logs torna-se mais resiliente e padronizado, acompanhado de uma ampliação substancial na cobertura de testes unitários para validar múltiplos cenários de captura e da documentação do gotcha associado (`monitor/docker_watcher.py`).
  * *Commit: `1939964` | Autor: @krlsedu*