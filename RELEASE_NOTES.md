Release Notes - v26.48.007

Abaixo estão as notas de atualização para a versão v26.48.007. Esta versão concentra-se na manutenção técnica e consistência interna dos fluxos de inteligência artificial da aplicação. O principal objetivo foi estabelecer uma nomenclatura uniforme para o agendamento e execução de tarefas assíncronas do provedor de IA, otimizando o rastreamento operacional e a manutenibilidade do sistema.

## 🚀 Features
*(Nenhuma alteração desta categoria nesta versão)*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
* **Monitor / AI Provider:** Padronização da nomenclatura das tasks assíncronas gerenciadas pelo provedor de inteligência artificial. A alteração visa alinhar as convenções de código e facilitar o monitoramento, logging e depuração de tarefas distribuídas no worker, prevenindo ambiguidades no roteamento e rastreio de execuções ligadas a serviços de IA (`monitor/ai_provider.py`).
  * *Commit: `4b5261d` | Autor: @krlsedu*