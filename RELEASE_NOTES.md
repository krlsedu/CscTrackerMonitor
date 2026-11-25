Release Notes - v26.48.005

Abaixo estão as notas de atualização para a versão v26.48.005. Esta versão introduz a rastreabilidade e agregação de métricas por serviço com a inclusão do metadado `service_name` em todo o ciclo de coleta e persistência de estatísticas. A mudança reformula a estrutura de armazenamento, motores de alerta e visualizações de bots, assegurando maior granularidade e precisão no monitoramento dos contêineres e aplicações.

## 🚀 Features
* **Monitoramento / Métricas:** Implementação do atributo `service_name` em todo o pipeline de coleta de estatísticas e métricas, abrangendo a captura via Docker watcher, parsing, persistência em banco de dados, motor de alertas e notificações via Telegram. A motivação técnica foi desvincular métricas puramente do ID/nome efêmero do contêiner e associá-las de forma consistente à entidade de serviço, permitindo agregações históricas mais confiáveis e enriquecimento visual nas consultas e alertas disparados. Essa mudança reflete em uma reformulação profunda da camada de persistência (`storage.py`) e expansão da suíte de testes automatizados para garantir integridade estrutural e de consultas (`monitor/storage.py`).
  * *Commit: `ce8751e` | Autor: @krlsedu*

## 🐛 Fixes
*(Nenhuma alteração desta categoria nesta versão)*

## 🔧 Chore
*(Nenhuma alteração desta categoria nesta versão)*