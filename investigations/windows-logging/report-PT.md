# Investigação de Windows Logging & Endpoint

## Visão Geral

Esta investigação teve como objetivo analisar logs de segurança do Windows e telemetria de endpoint para reconstruir atividade suspeita envolvendo autenticação, gestão de contas, execução de processos, atividade de ficheiros, comunicações de rede e utilização de PowerShell.

O objetivo não foi identificar indicadores isolados, mas correlacionar diferentes eventos Windows e Sysmon para compreender a sequência da atividade e determinar como um compromisso inicial poderia evoluir para persistência e atividade posterior no endpoint.

A investigação utilizou:

- Windows Security Event Logs
- Telemetria Sysmon
- Windows Event Viewer
- Histórico PowerShell PSReadLine
- Correlação através de Logon IDs, processos, utilizadores, timestamps e atividade de rede

---

## Fluxo da Investigação

A investigação acompanhou a atividade através de várias fases:

Falhas de autenticação  
↓  
Autenticação remota bem-sucedida  
↓  
Correlação da sessão  
↓  
Criação de conta  
↓  
Atribuição de privilégios  
↓  
Execução de processos  
↓  
Atividade de ficheiros  
↓  
Atividade de rede e DNS  
↓  
Investigação PowerShell

Em vez de analisar cada evento de forma independente, o objetivo foi reconstruir a atividade como uma timeline interligada.

---

## 1. Análise de Autenticação

A investigação começou pelo Windows Security Log.

Foram identificadas várias falhas de autenticação através do:

**Event ID 4625 — Failed Logon**

Uma única falha de autenticação é comum e não representa necessariamente atividade maliciosa.

Por esse motivo, procurei:

- Múltiplas falhas de autenticação num curto intervalo de tempo
- Tentativas repetidas contra a mesma conta
- Informação de origem comum entre as tentativas
- Uma autenticação bem-sucedida após as falhas

Este padrão pode indicar password guessing ou uma tentativa de brute force.

Posteriormente foi identificado:

**Event ID 4624 — Successful Logon**

A autenticação bem-sucedida foi analisada para determinar o tipo de acesso realizado.

O evento continha:

**Logon Type 10 — RemoteInteractive**

Este tipo de logon está associado a sessões interativas remotas, como Remote Desktop.

### Raciocínio do Analista

Uma autenticação bem-sucedida imediatamente após várias tentativas falhadas é significativamente mais interessante do que qualquer um desses eventos analisado isoladamente.

A combinação:

`4625 → falhas repetidas`

seguida de:

`4624 → autenticação remota bem-sucedida`

forneceu evidência suficiente para justificar uma investigação mais aprofundada.

---

## 2. Correlação da Sessão através do Logon ID

O evento de autenticação bem-sucedida continha um **Logon ID** associado à nova sessão.

Em vez de analisar os eventos seguintes de forma independente, utilizei esse identificador para correlacionar atividade posterior com a sessão autenticada.

Conceptualmente:

`Failed Logons → Successful RDP Logon → Logon ID`

O Logon ID tornou-se um ponto de pivot para o resto da investigação.

### Porque é Importante

Endereços IP e nomes de utilizador podem não fornecer contexto suficiente quando existem múltiplos utilizadores ou sessões ativas.

O Logon ID permite associar atividade a uma sessão autenticada específica e ajuda a reconstruir o que ocorreu após a obtenção de acesso.

---

## 3. Criação de Conta e Persistência

Depois de identificar a sessão remota suspeita, investiguei eventos relacionados com gestão de contas.

O seguinte evento foi relevante:

**Event ID 4720 — A user account was created**

A criação de uma conta pouco tempo depois de um acesso remoto suspeito pode indicar uma tentativa de estabelecer persistência.

Em seguida, foram analisadas alterações de membership de grupos através do:

**Event ID 4732 — A member was added to a security-enabled local group**

A investigação mostrou que a nova conta foi adicionada a grupos que forneciam capacidades adicionais no sistema.

A correlação mais importante foi verificar que os eventos de gestão da conta estavam associados à mesma sessão suspeita identificada durante a análise de autenticação.

### Raciocínio do Analista

A criação de uma conta, por si só, não significa necessariamente atividade maliciosa.

No entanto, a sequência:

`Acesso remoto suspeito`

→ `Criação de nova conta`

→ `Alterações de membership em grupos privilegiados`

aumenta significativamente a probabilidade de a conta ter sido criada como mecanismo de persistência.

---

## 4. Análise de Processos com Sysmon

Os Windows Security Logs forneceram visibilidade sobre autenticação e gestão de contas, mas foi necessária telemetria adicional do endpoint para perceber o que foi executado.

Para esta fase foi utilizado o Sysmon.

O principal evento analisado foi:

**Sysmon Event ID 1 — Process Create**

Os eventos de criação de processos fornecem contexto importante, incluindo:

- Process image
- Command line
- Process ID
- Process GUID
- Parent process
- Parent command line
- Contexto do utilizador
- Hashes do ficheiro

Esta informação permite reconstruir relações entre processos e identificar cadeias de execução suspeitas.

### Process Trees

As relações parent-child foram particularmente importantes.

Em vez de perguntar apenas:

> Que processo foi executado?

Também considerei:

> Que processo o iniciou?

Por exemplo:

`Browser`

→ `Executável descarregado`

→ `Utilitário do sistema`

Esta relação fornece muito mais contexto do que analisar cada processo individualmente.

---

## 5. Investigação do Ficheiro Descarregado

A telemetria de processos indicou que um ficheiro localizado na diretoria Downloads de um utilizador tinha sido executado.

Para investigar a origem desse ficheiro, foi analisado:

**Sysmon Event ID 15 — FileCreateStreamHash**

Este evento pode fornecer visibilidade sobre NTFS Alternate Data Streams, incluindo:

`Zone.Identifier`

O Windows pode criar este stream em ficheiros obtidos através de fontes externas, como browsers.

A metadata associada pode conter informação sobre a origem do ficheiro descarregado.

Isto permitiu estabelecer a relação:

`Browser`

→ `Ficheiro descarregado`

→ `Origem do download`

sem depender exclusivamente do histórico do browser.

### Raciocínio do Analista

A presença de um executável numa diretoria Downloads não é suficiente para o classificar como malicioso.

Correlacionar o processo associado ao ficheiro, a metadata do download, a sua execução e a atividade subsequente fornece evidência muito mais forte.

---

## 6. Atividade no Sistema de Ficheiros

Foi analisada atividade adicional de ficheiros através do:

**Sysmon Event ID 11 — File Create**

A telemetria de criação de ficheiros pode ajudar a identificar ficheiros escritos por processos suspeitos e potenciais artefactos de persistência.

Os campos mais relevantes incluem:

- Image
- TargetFilename
- ProcessId
- ProcessGuid
- User

Ao correlacionar o processo responsável pela criação de um ficheiro com atividade anterior, é possível determinar se esse ficheiro pertence à mesma cadeia de execução.

---

## 7. Atividade de Rede

A execução de processos, por si só, não permite determinar se um processo suspeito comunicou com sistemas externos.

Para isso, foi utilizado:

**Sysmon Event ID 3 — Network Connection**

Alguns dos campos relevantes incluem:

- Image
- SourceIp
- SourcePort
- DestinationIp
- DestinationPort
- DestinationHostname
- ProcessId
- ProcessGuid

Esta telemetria permite associar uma ligação de rede diretamente ao processo responsável pela comunicação.

Isto é particularmente importante durante a investigação de possível atividade de **Command & Control (C2)**.

---

## 8. Análise DNS

As ligações de rede foram posteriormente correlacionadas com atividade DNS através do:

**Sysmon Event ID 22 — DNS Query**

A telemetria DNS permite identificar os nomes de domínio consultados pelos processos no endpoint.

Isto permitiu correlacionar:

`Processo`

→ `DNS Query`

→ `Infraestrutura de destino`

→ `Ligação de rede`

Esta correlação fornece mais contexto do que analisar apenas um endereço IP, permitindo compreender melhor a infraestrutura com a qual o processo tentou comunicar.

---

## 9. Análise do Histórico PowerShell

A fase final da investigação analisou o histórico de comandos PowerShell.

O histórico PSReadLine encontra-se normalmente em:

`C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`

A investigação analisou o histórico de múltiplos perfis de utilizadores locais, em vez de se concentrar apenas numa única conta.

Isto demonstrou que evidência relevante pode estar distribuída por diferentes contextos de utilizador no mesmo endpoint.

O histórico PowerShell pode revelar comandos relacionados com:

- System discovery
- Configuração de rede
- Manipulação de serviços
- Alterações ao Registry
- Configuração de acesso remoto
- Atividade administrativa

### Limitações Importantes

O histórico PSReadLine não deve ser tratado como um audit trail completo.

Alguns comandos podem não estar presentes, o histórico pode ser eliminado e execuções PowerShell não interativas podem não aparecer neste ficheiro.

Para maior visibilidade, devem também ser consideradas outras fontes de logging PowerShell, como **Script Block Logging**, quando disponíveis.

---

## Event IDs Principais

| Fonte | Event ID | Finalidade |
|---|---:|---|
| Windows Security | 4624 | Successful Logon |
| Windows Security | 4625 | Failed Logon |
| Windows Security | 4720 | User Account Created |
| Windows Security | 4732 | Member Added to Local Group |
| Sysmon | 1 | Process Create |
| Sysmon | 3 | Network Connection |
| Sysmon | 11 | File Create |
| Sysmon | 15 | FileCreateStreamHash |
| Sysmon | 22 | DNS Query |

---

## Principais Aprendizagens

A principal aprendizagem desta investigação foi perceber que eventos individuais raramente contam a história completa.

Uma falha de autenticação pode ser normal.

Um login RDP bem-sucedido pode ser legítimo.

Uma nova conta local pode resultar de atividade administrativa.

Uma ligação de rede pode pertencer a software legítimo.

O contexto surge quando estes eventos são correlacionados.

Uma versão simplificada da cadeia de investigação foi:

`Falhas de autenticação`

→ `Autenticação remota bem-sucedida`

→ `Identificação da sessão`

→ `Criação de conta`

→ `Atribuição de privilégios`

→ `Execução de processos`

→ `Atividade de ficheiros`

→ `Comunicação de rede`

→ `Atividade DNS`

→ `Artefactos PowerShell`

A investigação reforçou a importância de utilizar múltiplas fontes de telemetria e fazer pivot através de identificadores como Logon IDs, Process IDs, Process GUIDs, utilizadores, timestamps, ficheiros e indicadores de rede.

---

## Competências Praticadas

- Análise de Windows Event Logs
- Investigação de autenticação Windows
- Análise de atividade RDP
- Correlação de eventos
- Correlação através de Logon ID
- Deteção de mecanismos de persistência
- Análise Sysmon
- Análise de process trees
- Investigação de atividade de ficheiros
- Análise da origem de downloads
- Análise de ligações de rede
- Investigação DNS
- Análise de artefactos PowerShell
- Reconstrução de timelines de ataque

---

## Reflexão Final

A principal aprendizagem deste lab não foi memorizar Event IDs.

A competência mais importante foi aprender a avançar de uma evidência para a seguinte e correlacionar diferentes fontes de telemetria.

**Os Event IDs dizem-nos o que aconteceu.  
Os campos dos eventos fornecem o contexto.  
A correlação conta-nos a história.**

Esta investigação demonstrou como logs de autenticação, eventos de gestão de contas, telemetria Sysmon e artefactos PowerShell podem ser combinados para reconstruir atividade suspeita num endpoint Windows.

---

> **Nota sobre o lab:** Este relatório documenta a metodologia de investigação e as aprendizagens obtidas num ambiente controlado de treino. Respostas dos desafios, flags, credenciais e indicadores específicos foram intencionalmente omitidos.
