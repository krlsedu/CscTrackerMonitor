Release Notes - v26.48.008

Abaixo estão as notas de atualização para a versão v26.48.008. Esta versão introduz um mecanismo inteligente e automatizado para detecção de anomalias operacionais na plataforma de monitoramento, fortalecendo a observabilidade preventiva e a resposta rápida a incidentes. Com a integração de algoritmos de análise, persistência dedicada, motor de alertas e suporte a notificações via Telegram e painéis no Grafana, o sistema passa a identificar comportamentos anômalos em tempo real com alta precisão técnica.

## 🚀 Features
* **Monitoramento / Detecção de Anomalias:** Implementação do motor completo de detecção de anomalias com integração a provedores de inteligência artificial, persistência de métricas e disparo automatizado de alertas via Telegram e Grafana. A adição deste recurso visa mitigar riscos operacionais de indisponibilidade ou degradação de performance através da identificação precoce de comportamentos fora do padrão nas métricas dos contêineres e serviços rastreados pelo Docker Watcher. Com isso, a equipe de engenharia e operações ganha visibilidade analítica em tempo real, reduzindo significativamente o Mean Time to Detect (MTTD) e o Mean Time to Resolve (MTTR) de incidentes críticos (`monitor/anomaly_detector.py`).
  * *Commit: `a9d591a` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*