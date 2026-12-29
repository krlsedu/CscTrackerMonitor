Release Notes - v26.53.002

Abaixo estão as notas de atualização para a versão v26.53.002. Esta versão introduz melhorias substanciais nos mecanismos de detecção de anomalias, descarte inteligente de ruídos e sondagem contínua de integridade do sistema. Além disso, traz uma reestruturação profunda na camada de persistência com a introdução de migrações dedicadas, elevando a resiliência operacional e a confiabilidade de alertas do monitor.

## 🚀 Features
* **Monitor / Alert Engine & Detecção de Anomalias:** Aprimoramento e expansão das regras de probe, drop e resiliência em todo o pipeline de observabilidade, adicionando novas métricas de monitoramento, suporte a migrações estruturadas do banco de dados e enriquecimento da camada de parsing e bots para mitigar alertas falsos e aumentar a tolerância a falhas sob alta carga (`monitor/anomaly_detector.py`).
  * *Commit: `131ef5a` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*