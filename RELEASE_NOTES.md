Release Notes - v26.49.001

Abaixo estão as notas de atualização para a versão v26.49.001. Esta versão introduz aprimoramentos significativos no mecanismo de monitoramento com a adição do suporte ao label `watch_http`, permitindo inspeção e detecção de anomalias direcionadas ao tráfego HTTP dos containers monitorados. Além disso, foi estruturada a automação do fluxo de releases via GitHub Actions, garantindo padronização e confiabilidade no processo de entrega e versionamento do projeto.

## 🚀 Features
* **Monitor / Docker Watcher:** Implementação do suporte ao label `watch_http` na detecção de anomalias e na inspeção de containers Docker, ampliando os mecanismos de captura de métricas e persistência com cobertura abrangente de testes unitários (`monitor/anomaly_detector.py`). A evolução permite identificar e monitorar explicitamente containers designados para tráfego e comportamento HTTP, aumentando a acurácia dos diagnósticos e evitando falso-positivos em serviços que expõem endpoints web.
  * *Commit: `37bc17c` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
* **CI/CD / Workflows:** Criação da pipeline automatizada de publicação de release via GitHub Actions no arquivo `release-file.yml`, acompanhada pelo registro de decisões arquiteturais do projeto (`.github/workflows/release-file.yml`). A iniciativa padroniza e automatiza o processo de empacotamento e entrega de novos artefatos de versão, eliminando intervenções manuais propensas a erro e acelerando o ciclo de deployment.
  * *Commit: `583baa6` | Autor: @krlsedu*