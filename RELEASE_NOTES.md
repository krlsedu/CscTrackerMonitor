Release Notes - v26.48.013

Abaixo estão as notas de atualização para a versão v26.48.013. Esta versão introduz aprimoramentos robustos no pipeline de monitoramento e detecção de anomalias, implementando o cálculo de métricas de percentil 99 (p99) acompanhado de política de escalonamento quintuplicado (5x) para mitigação de falsos positivos e maior sensibilidade operacional. Além disso, traz melhorias substanciais na observabilidade por meio da padronização das legendas nos painéis do Grafana, garantindo visualização consistente e ágil para o time de operações.

## 🚀 Features
* **Monitoramento e Detecção de Anomalias:** Implementação do suporte ao percentil 99 (p99) e introdução de regra de escalonamento 5x no motor de anomalias e alertas, abrangendo novas diretrizes de configuração, persistência dedicada em storage e ampla cobertura de testes unitários. A motivação técnica foi aumentar a precisão na detecção de desvios extremos de latência e comportamento fora do padrão em caudas longas sem disparar alarmes indevidos em oscilações transitórias. O impacto prático é uma observabilidade refinada e maior resiliência na esteira de alertas operacionais (`monitor/anomaly_detector.py`).
  * *Commit: `34ca289` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
* **Dashboards e Observabilidade:** Padronização e enriquecimento das legendas dos painéis do Grafana para métricas do monitor CSCTracker. A alteração visa eliminar ambiguidades de identificação entre séries temporais correlacionadas e manter alinhamento estético-operacional com as convenções de observabilidade da equipe. O impacto direto é a melhora na legibilidade dos gráficos e a redução do tempo de resposta (MTTD/MTTR) durante a análise e triagem de incidentes (`grafana/dashboard_csctracker_monitor.json`).
  * *Commit: `66040ce` | Autor: @krlsedu*