Release Notes - v26.48.015

Abaixo estão as notas de atualização para a versão v26.48.015. Esta release consolida a preparação do projeto para abertura de repositório e suporte internacional, introduzindo internacionalização (i18n) em alertas e comandos do bot, bem como templates de governança e documentação multilíngue. Adicionalmente, foram aplicados ajustes finos de segurança operacional e integração contínua para isolamento de arquivos locais e vinculação de documentação externa via Wiki.

## 🚀 Features
* **Monitor / i18n & Governança:** Implementação de suporte completo a internacionalização (i18n) no ecossistema de monitoramento, cobrindo o provedor de IA, detector de anomalias, mecanismo de alertas, observador Docker e bot do Telegram, acompanhada pela criação do dashboard do Grafana em inglês (`dashboard_csctracker_monitor_en.json`) e suíte de testes unitários dedicada (`tests/test_i18n.py`). A iniciativa também estrutura as diretrizes de governança de código aberto com documentações essenciais (README multilíngue, CODE_OF_CONDUCT, CONTRIBUTING, SECURITY, LICENSE) e templates padronizados para Issues e Pull Requests, além de otimizar o build com o `.dockerignore` e a esteira de CI, garantindo consistência em implantações globais (`monitor/i18n.py`).
  * *Commit: `7af46f8` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
* **Documentação:** Vinculação dos links de acesso à GitHub Wiki oficial diretamente nos documentos de apresentação do projeto (`README.md` e `README.pt-BR.md`), centralizando o compartilhamento de conhecimento e atualizando os registros de memória e handoff técnico da equipe para melhorar a navegabilidade de guias e manuais de arquitetura (`README.md`).
  * *Commit: `6cb079f` | Autor: @krlsedu*
* **Configuração & Governança:** Adequação de segurança e higiene de repositório para abertura pública através do isolamento de diretórios locais via `.gitignore`, remoção de definições de agentes locais expostas e ajuste no gatilho de notificações CI/CD para assegurar fluxos de automação estáveis sem vazamento de dados internos (`.gitignore`).
  * *Commit: `18ed564` | Autor: @krlsedu*