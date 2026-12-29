Release Notes - v26.53.001

Abaixo estão as notas de atualização para a versão v26.53.001. Esta versão foca no aprimoramento substancial dos mecanismos de triagem inteligente via IA e na introdução da versão 2 do sistema de cache de análises e persistência. Com essas alterações, o sistema ganha maior resiliência no processamento e avaliação de alertas, além de otimizar significativamente os custos e a latência de chamadas a provedores externos de IA.

## 🚀 Features
* **Triagem de Alertas & IA:** Implementada uma reestruturação profunda no provedor de inteligência artificial e no motor de alertas, acompanhada da introdução do cache v2 e persistência aprimorada (`monitor/ai_provider.py`). A alteração foi motivada pela necessidade de otimizar o consumo de tokens, diminuir o tempo de resposta nas análises recorrentes e evitar processamento redundante de eventos similares. O impacto prático inclui um processamento de triagem mais veloz, redução nos custos operacionais com IA, maior confiabilidade no disparo de notificações e cobertura abrangente de testes automatizados dedicados ao fluxo.
  * *Commit: `87fe60a` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*