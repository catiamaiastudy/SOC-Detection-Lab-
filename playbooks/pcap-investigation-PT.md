# Playbook de Investigação de PCAP

Um workflow prático para investigar tráfego de rede suspeito utilizando o Wireshark.

Este playbook foi criado para responder a uma pergunta:

> **Recebi um PCAP de um possível incidente de segurança. Por onde começo?**

---

## 1. Compreender o Objetivo da Investigação

Antes de aplicar filtros, define o que estás a tentar descobrir.

Exemplos:

- O servidor foi comprometido?
- Que host iniciou a atividade suspeita?
- Foi feito upload de um ficheiro malicioso?
- Foram comprometidas credenciais?
- Foi executado código?
- O atacante moveu-se para outros sistemas?
- Houve exfiltração de dados?

Transforma a pergunta numa hipótese.

```text
Pergunta
↓
Hipótese
↓
Evidência necessária
↓
Fonte de dados / protocolo
↓
Filtro
↓
Descoberta
↓
Próximo pivot
```

### Exemplo

```text
Pergunta:
Foi feito upload de um ficheiro malicioso?

Hipótese:
O atacante enviou um ficheiro para o servidor web.

Evidência necessária:
Um pedido HTTP contendo dados de um ficheiro.

Onde procurar:
Pedidos HTTP POST, request bodies, content types e filenames.

Descoberta:
ZIP suspeito enviado para um endpoint administrativo.

Próximo pivot:
Filename → URI de destino → pedidos subsequentes envolvendo o artefacto enviado.
```

---

## 2. Estabelecer a Baseline

Não comeces imediatamente por procurar um ataque específico.

Primeiro compreende o que existe dentro da captura.

### Perguntas a responder

- Que hosts estão a comunicar?
- Que endereços IP geram mais tráfego?
- Que protocolos estão presentes?
- Que servidores e serviços conseguimos identificar?
- Que período temporal é abrangido pela captura?
- Existem endereços IP externos a comunicar com sistemas internos?

### Vistas úteis no Wireshark

```text
Statistics → Protocol Hierarchy
Statistics → Conversations
Statistics → Endpoints
```

Estas vistas fornecem um mapa inicial da atividade de rede antes de iniciares uma investigação mais profunda.

---

## 3. Identificar Pivots Úteis

Um **pivot** é uma informação já conhecida que pode ser utilizada para descobrir atividade relacionada.

Exemplos:

```text
IP address
Hostname
Username
URI
Filename
Domain
Timestamp
User-Agent
Session / token
Suspicious parameter
```

### Princípio do pivot

```text
Descoberta
   ↓
Extrair indicador
   ↓
Pesquisar esse indicador
   ↓
Descobrir atividade relacionada
   ↓
Extrair novo indicador
   ↓
Repetir
```

Não recomeces a investigação após cada descoberta.

**Utiliza aquilo que já sabes como pivot.**

---

## 4. Investigar Tráfego HTTP

Começa de forma abrangente:

```wireshark
http
```

Apenas requests:

```wireshark
http.request
```

Pedidos GET:

```wireshark
http.request.method == "GET"
```

Pedidos POST:

```wireshark
http.request.method == "POST"
```

Tráfego envolvendo um IP específico:

```wireshark
ip.addr == x.x.x.x
```

Requests provenientes de uma origem específica:

```wireshark
ip.src == x.x.x.x && http.request
```

Pesquisar um URI ou artefacto conhecido:

```wireshark
http.request.uri contains "example"
```

### Lembra-te

`GET` é normalmente utilizado para pedir ou obter um recurso.

`POST` é normalmente utilizado para enviar dados para o servidor.

Um pedido POST **não é automaticamente malicioso**.

Inspeciona sempre:

```text
Method
URI
Headers
Content-Type
Request body
Source
Destination
Timestamp
Server response
```

---

## 5. Seguir a Conversação

Um pacote raramente conta a história toda.

Quando identificares tráfego suspeito:

```text
Right-click packet
→ Follow
→ TCP Stream
```

Para tráfego HTTP, utiliza também as opções relevantes de HTTP stream/conversation quando estiverem disponíveis.

Isto permite visualizar a interação completa entre cliente e servidor, em vez de analisar apenas pacotes individuais.

Procura:

```text
Requests
Responses
Credentials
Commands
Tokens
JSON
Form data
Filenames
Errors
Application information
```

---

## 6. Investigar Pedidos POST Suspeitos

Quando encontrares um POST interessante, pergunta:

```text
Quem o enviou?
↓
Para onde foi enviado?
↓
Que dados foram enviados?
↓
O que respondeu o servidor?
↓
O que aconteceu a seguir?
```

Inspeciona content types como:

```text
application/x-www-form-urlencoded
application/json
multipart/form-data
```

Atividade POST potencialmente interessante inclui:

```text
Authentication
Account creation
Configuration changes
API operations
File uploads
Command submission
```

Não assumas o que aconteceu apenas com base no método HTTP.

---

## 7. Investigar Uploads de Ficheiros

Procura:

```text
POST requests
Upload-related URIs
multipart/form-data
filename=
Content-Disposition
Suspicious file extensions
```

Ficheiros executáveis server-side potencialmente interessantes incluem:

```text
.jsp
.php
.aspx
```

Arquivos como `.zip` também podem conter conteúdo executável ou malicioso.

Depois de identificares um artefacto enviado:

```text
Filename
↓
Destino do upload
↓
Onde foi armazenado/implementado?
↓
Pesquisar tráfego subsequente pelo artefacto
↓
Foi acedido ou executado?
```

**Upload não prova execução.**

---

## 8. Investigar Possíveis Web Shells

Possíveis indicadores incluem pedidos para scripts server-side contendo parâmetros como:

```text
cmd
command
exec
```

Exemplo:

```text
POST /uploads/example.jsp

cmd=whoami
```

Pergunta:

```text
O ficheiro tinha sido enviado anteriormente?
O URI foi acedido posteriormente?
Foram enviados comandos do sistema operativo?
O que respondeu o servidor?
Foram enviados comandos adicionais?
```

Depois de identificares uma web shell, esta torna-se um pivot de elevado valor.

Pesquisa **todos os pedidos subsequentes para esse URI**.

---

## 9. Construir a Timeline

Regista atividade importante enquanto investigas.

Não esperes pelo fim.

```text
Timestamp | Source | Destination | Activity | Evidence
```

Exemplo:

```text
08:01:12 | Attacker | Server | Suspicious HTTP request | URI...
08:02:34 | Attacker | Server | Account creation | POST...
08:03:10 | Attacker | Server | File upload | example.zip
08:03:57 | Attacker | Server | Command execution | cmd=ls
```

A timeline ajuda a revelar a cadeia de ataque e a identificar evidência em falta.

---

## 10. Distinguir Evidência de Inferência

Separa sempre:

```text
O que foi observado
```

de:

```text
O que acreditamos que significa
```

Exemplo:

**Observado**

```text
POST /shell.jsp
cmd=whoami
```

**Inferência**

```text
O pedido aparenta ser uma tentativa de execução de um comando do sistema operativo através de uma possível web shell.
```

Para aumentar o nível de confiança, procura:

```text
Server response
Command output
Subsequent attacker activity
Endpoint logs
Other corroborating evidence
```

### Importante

```text
Vulnerável ≠ Explorado

Upload ≠ Execução

Request ≠ Ação bem-sucedida

Tentativa de privilege escalation ≠ Privilege escalation bem-sucedida
```

---

## 11. Ciclo de Investigação

Quando não souberes como avançar, regressa a este processo:

```text
1. O que estou a tentar provar?

2. Que evidência permitiria prová-lo?

3. Onde existiria essa evidência?

4. O que já sei?

5. O que posso utilizar como pivot?

6. O que aconteceu imediatamente antes e depois?

7. Consigo confirmar que a ação foi bem-sucedida?
```

Não perguntes:

> **Que filtro do Wireshark resolve esta questão?**

Pergunta:

> **Que evidência estou à procura e onde esperaria encontrá-la?**

O filtro vem depois.

---

## Referência Rápida

| Objetivo | Ponto de partida |
|---|---|
| Compreender o PCAP | Protocol Hierarchy / Conversations / Endpoints |
| Investigar tráfego web | `http` |
| Encontrar pedidos HTTP | `http.request` |
| Encontrar atividade POST | `http.request.method == "POST"` |
| Investigar um host | `ip.addr == x.x.x.x` |
| Investigar atividade proveniente de um host | `ip.src == x.x.x.x` |
| Pesquisar um URI | `http.request.uri contains "..."` |
| Reconstruir uma conversação | Follow TCP Stream |
| Investigar um upload | POST → Content-Type → filename → body |
| Investigar uma web shell | URI → parameters → commands → response |
| Reconstruir a sequência do ataque | Timeline + pivots |

---

## Template de Notas de Investigação

```text
Hipótese:

Evidência necessária:

Fonte de dados / protocolo:

Filtro / query:

Descoberta:

Confiança:

Próximo pivot:
```

---

> Este playbook evolui com cada investigação. Novas técnicas, filtros, protocolos e lições aprendidas devem ser adicionados à medida que forem encontrados.
