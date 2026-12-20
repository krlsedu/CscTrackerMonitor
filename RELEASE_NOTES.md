Release Notes - v26.51.001

Abaixo estão as notas de atualização para a versão v26.51.001. Esta versão introduz melhorias substanciais na flexibilidade de cálculo de métricas com a adição de janelas temporais por minutos e limites dinâmicos de amostras no armazenamento de monitoramento. Além disso, aprimora a resiliência operacional da coleta de dados por meio da implementação de mecanismos automáticos de reconexão para instâncias remotas do Docker.

## 🚀 Features
* **Métricas e Armazenamento:** Implementação de suporte aos parâmetros `minutes` e `window_count` para a definição flexível de janelas temporais e amostragem de dados agregados no monitoramento de containers (`monitor/storage.py`). A alteração permite que as consultas e agregações considerem intervalos baseados em tempo real (minutos decorridos) e limites discretos de registros na janela analisada, oferecendo maior precisão analítica no cálculo de consumo de recursos e na geração de alertas, além de atualizar a camada de orquestração no `app.py` e documentações do projeto.
  * *Commit: `c2abd2c` | Autor: @krlsedu*
* **Docker Watcher:** Implementação de suporte à reconexão automática e gerenciamento de falhas para daemons Docker remotos (`monitor/docker_watcher.py`). A evolução introduz parâmetros de configuração e rotinas ativas para recuperar o canal de comunicação caso hosts remotos sofram intermitências de rede ou reinicializações, eliminando a interrupção permanente da coleta de métricas sem a necessidade de reiniciar a aplicação de monitoramento.
  * *Commit: `d2b7fba` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*