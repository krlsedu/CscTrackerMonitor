Release Notes - v26.48.012

Abaixo estão as notas de atualização para a versão v26.48.012. Esta versão tem como objetivo principal aprimorar a resiliência operacional e a observabilidade do sistema, promovendo a otimização da exposição do endpoint de métricas e uma expressiva redução de ruído no envio de alertas. Foram implementadas melhorias substanciais no motor de alertas, na persistência de dados e nos parsers de monitoramento, acompanhadas de ampla cobertura de testes para assegurar maior precisão e estabilidade na triagem de incidentes.

## 🚀 Features
* **Observabilidade e Gestão de Alertas:** Implementação de mecanismos avançados de filtragem e otimização para o endpoint `/metrics`, acompanhados de uma reestruturação abrangente no motor de alertas e no sistema de persistência de dados. A iniciativa foi motivada pela necessidade crítica de mitigar a fadiga de alertas e diminuir a sobrecarga causada por notificações redundantes ou ruidosas, além de garantir maior eficiência na coleta de telemetria. Com a evolução dos analisadores (`parser.py`), do provedor de IA e dos componentes de despacho via Telegram, o monitoramento ganha maior precisão no processamento de eventos do Docker e na entrega de métricas limpas, aumentando significativamente a assertividade da equipe técnica durante a resposta a incidentes (`monitor/alert_engine.py`).
  * *Commit: `df8ed3d` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*