Release Notes - v26.48.004

Abaixo estão as notas de atualização para a versão v26.48.004. Esta versão foca na melhoria da observabilidade e no monitoramento da aplicação com a introdução de uma nova rota dedicada à coleta de métricas e status operacional. A entrega inclui a implementação completa da infraestrutura de testes automatizados para validar a integridade dos dados expostos, garantindo maior confiabilidade e visibilidade para a sustentação do serviço.

## 🚀 Features
* **Monitoramento / Métricas:** Implementação do novo endpoint `GET /stats`, responsável por expor dados estatísticos e métricas operacionais consolidadas da aplicação, permitindo que ferramentas externas de monitoramento e equipes de operação acompanhem a saúde e o desempenho do serviço em tempo real. A alteração inclui a definição dos esquemas de dados da rota e a cobertura completa de testes unitários/integrados para assegurar o payload de resposta correto (`app.py`).
  * *Commit: `95bfb1a` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*