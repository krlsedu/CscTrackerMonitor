Release Notes - v26.48.014

Abaixo estão as notas de atualização para a versão v26.48.014. Esta versão introduz o módulo avançado de detecção e persistência de anomalias de tráfego HTTP, visando elevar a observabilidade e a identificação precoce de comportamentos atípicos na aplicação. As alterações abrangem desde novas parametrizações de monitoramento até a cobertura integral por testes unitários e atualização da documentação técnica do sistema.

## 🚀 Features
* **Monitor / Detecção de Anomalias:** Implementação do mecanismo de detecção e rastreamento de anomalias em tráfego HTTP (`CSCTRACKER-133`), agregando novas regras de monitoramento, configuração dedicada de limiares operacionais e rotinas de armazenamento otimizado para auditoria e histórico (`monitor/anomaly_detector.py`). A motivação técnica foi suprir a necessidade de identificar padrões anômalos de requisições e respostas HTTP (como picos de erros ou volumetria suspeita) de forma proativa. O impacto operacional consiste em maior confiabilidade para a infraestrutura, suporte imediato à mitigação de incidentes e cobertura de testes automatizados para assegurar a consistência dos algoritmos de detecção (`tests/test_anomaly_detector.py`).
  * *Commit: `6e7314a` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*