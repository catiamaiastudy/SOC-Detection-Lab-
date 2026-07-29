# Investigação de Comprometimento do TeamCity

## Resumo Executivo

Uma investigação de tráfego de rede identificou o comprometimento de um servidor JetBrains TeamCity vulnerável.

A análise da captura de tráfego revelou que o atacante explorou uma vulnerabilidade de bypass de autenticação que afetava o TeamCity 2023.11.3. Após o comprometimento inicial, o atacante criou uma conta de utilizador privilegiada, implementou uma web shell JSP para estabelecer acesso persistente e utilizou-a para executar comandos no servidor comprometido.

A análise posterior revelou a manipulação de um ficheiro contendo credenciais e uma tentativa sem sucesso de escapar do ambiente contentorizado e aceder ao sistema anfitrião.

A investigação permitiu reconstruir a sequência do ataque, desde a exploração inicial até às atividades de pós-exploração, através da análise de tráfego de rede no Wireshark e do mapeamento dos comportamentos relevantes do atacante para o framework MITRE ATT&CK.

## Âmbito da Investigação

A investigação focou-se no tráfego de rede capturado durante uma suspeita de comprometimento de um servidor JetBrains TeamCity.

A captura de pacotes (PCAP) foi analisada utilizando o Wireshark para identificar atividade de rede suspeita, determinar o método de exploração e reconstruir as ações do atacante após o comprometimento inicial.

A análise focou-se em:

- Identificar a versão afetada do TeamCity e a vulnerabilidade associada
- Identificar o atacante e a atividade de rede relevante
- Analisar pedidos HTTP associados à exploração e pós-exploração
- Identificar mecanismos de persistência e execução de comandos
- Reconstruir a timeline do ataque
- Mapear comportamentos relevantes do atacante para MITRE ATT&CK

## Principais Conclusões

- O servidor comprometido executava JetBrains TeamCity 2023.11.3, uma versão afetada pela `CVE-2024-27198`, uma vulnerabilidade de bypass de autenticação.
- Após a exploração, o atacante criou uma nova conta de utilizador e atribuiu-lhe a role `SYSTEM_ADMIN`, obtendo privilégios administrativos no servidor TeamCity.
- O atacante fez upload e implementou uma web shell JSP maliciosa, permitindo execução remota de comandos no servidor TeamCity comprometido.
- Utilizando a web shell, o atacante modificou `/tmp/Creds.txt`, escrevendo novas credenciais (`a1l4m:youarecompromised`) no ficheiro.
- O atacante tentou escapar do ambiente contentorizado e obter acesso ao host subjacente através da montagem do filesystem do host num novo container e da utilização de `chroot`. A tentativa observada não teve sucesso.

## Timeline do Ataque

A seguinte timeline foi reconstruída a partir do tráfego de rede observado na captura de pacotes.

| Sequência | Atividade | Evidência |
|---|---|---|
| 1 | Exploração do TeamCity | Atividade HTTP consistente com exploração da `CVE-2024-27198` contra TeamCity 2023.11.3 |
| 2 | Criação de conta administrativa | Foi criado um novo utilizador TeamCity com a role `SYSTEM_ADMIN` |
| 3 | Atividade de token de autenticação | Foram observados pedidos ao endpoint REST API de tokens para a conta recém-criada |
| 4 | Upload de plugin malicioso | `NSt8bHTg.zip` foi enviado através de `/admin/pluginUpload.html` |
| 5 | Implementação da web shell | O plugin continha `NSt8bHTg.jsp`, que aceitava comandos através do parâmetro `cmd` |
| 6 | Primeira execução de comando confirmada | Às `2024-06-30 08:03:57`, o atacante executou `ls` através da web shell JSP |
| 7 | Manipulação de dados de credenciais | O atacante sobrescreveu `/tmp/Creds.txt` com novas credenciais |
| 8 | Tentativa de container escape | O atacante tentou aceder ao host subjacente utilizando Docker volume mounting e `chroot` |

# Análise Técnica

## 1. Identificação da Versão do TeamCity

A análise do tráfego HTTP identificou a aplicação alvo como JetBrains TeamCity.

A informação observada sobre a aplicação indicou que o servidor afetado executava TeamCity versão `2023.11.3`.

A identificação da versão exata do software foi importante porque permitiu determinar se o servidor era afetado por vulnerabilidades conhecidas e forneceu contexto para a atividade HTTP suspeita observada posteriormente na captura.

**Software identificado:**

- Produto: JetBrains TeamCity
- Versão: `2023.11.3`

**Método de investigação:**

Ao investigar um serviço web desconhecido, as respostas HTTP podem revelar informações sobre a aplicação e respetiva versão através de headers, response bodies, banners ou conteúdo específico da aplicação.

Depois de identificar uma versão, esta pode ser correlacionada com advisories de segurança do fabricante e vulnerabilidades conhecidas.

## 2. Identificação da Vulnerabilidade

Após identificar a versão do TeamCity, foram investigadas vulnerabilidades conhecidas que afetavam o TeamCity `2023.11.3`.

A análise identificou a `CVE-2024-27198`, uma vulnerabilidade de bypass de autenticação que afeta instalações vulneráveis do TeamCity On-Premises.

A vulnerabilidade pode permitir que um atacante não autenticado contorne a autenticação e aceda a endpoints autenticados, incluindo funcionalidades que podem permitir ações administrativas.

A atividade de rede posteriormente observada no PCAP, incluindo a criação de uma conta TeamCity privilegiada, era consistente com atividade de pós-exploração associada a esta vulnerabilidade.

**Método de investigação:**

Quando é identificado um serviço potencialmente vulnerável:

1. Identificar o produto e a versão exata.
2. Pesquisar advisories de segurança do fabricante e bases de dados de vulnerabilidades para CVEs aplicáveis.
3. Compreender o que a vulnerabilidade permite ao atacante fazer.
4. Comparar o comportamento esperado da exploração com a evidência observada.
5. Evitar confirmar uma exploração apenas porque a versão do software é vulnerável.

## 3. Criação de Conta Privilegiada

Após a atividade de exploração suspeita, o atacante submeteu um pedido HTTP POST direcionado ao endpoint REST de utilizadores do TeamCity:

`/app/rest/users`

A análise do payload do pedido revelou a criação de uma nova conta de utilizador com a role `SYSTEM_ADMIN`.

Os campos relevantes observados no pedido incluíam:

```json
{
  "username": "c91oyemw",
  "password": "[REDACTED]",
  "roles": {
    "role": [{
      "roleId": "SYSTEM_ADMIN",
      "scope": "g"
    }]
  }
}
```

A role `SYSTEM_ADMIN` indica que foram atribuídos privilégios administrativos à conta recém-criada dentro do TeamCity.

A resposta HTTP subsequente confirmou a presença do novo utilizador, fornecendo evidência adicional de que o pedido de criação da conta foi bem-sucedido.

**Método de investigação:**

Ao investigar criação suspeita de contas através de uma aplicação web ou API:

1. Identificar pedidos HTTP associados a endpoints de gestão de utilizadores.
2. Inspecionar os bodies dos pedidos POST procurando atributos como usernames, roles e permissões.
3. Determinar o nível de privilégio atribuído à nova conta.
4. Inspecionar a resposta do servidor para determinar se a operação foi bem-sucedida.
5. Correlacionar atividade subsequente envolvendo a identidade recém-criada.

## 4. Implementação da Web Shell

Após a criação da conta privilegiada, o atacante fez upload de um plugin TeamCity malicioso através da funcionalidade de upload de plugins.

O tráfego de rede revelou um pedido HTTP POST para:

`/admin/pluginUpload.html`

A análise do pedido revelou o upload do seguinte arquivo:

`NSt8bHTg.zip`

A inspeção do conteúdo enviado identificou um ficheiro JSP dentro do plugin:

```text
buildServerResources/NSt8bHTg.jsp
```

O código JSP obtinha comandos através de um parâmetro HTTP chamado `cmd`:

```java
String query = request.getParameter("cmd");
```

Foram posteriormente observados pedidos HTTP direcionados ao JSP implementado:

```text
POST /plugins/NSt8bHTg/NSt8bHTg.jsp
```

Estes pedidos forneciam comandos do sistema operativo através do parâmetro `cmd`, incluindo o primeiro comando observado:

```text
cmd=ls
```

Esta atividade confirmou que `NSt8bHTg.jsp` estava a ser utilizado como web shell, fornecendo ao atacante execução remota de comandos no servidor comprometido.

**Método de investigação:**

Ao investigar a possível implementação de uma web shell:

1. Identificar uploads suspeitos de ficheiros ou plugins no tráfego HTTP.
2. Inspecionar endpoints de upload, nomes de ficheiros, content types e request bodies.
3. Analisar o conteúdo enviado procurando ficheiros executáveis server-side, como `.jsp`, `.php`, `.aspx` ou tecnologias semelhantes.
4. Procurar parâmetros que possam aceitar comandos, como `cmd`, `command` ou `exec`.
5. Pesquisar tráfego subsequente por pedidos direcionados ao recurso enviado.
6. Correlacionar os parâmetros fornecidos com comandos do sistema operativo.
7. Sempre que possível, confirmar a execução através das respostas do servidor ou de outros efeitos observáveis.

## 5. Execução de Comandos

Após implementar a web shell JSP, o atacante começou a enviar comandos do sistema operativo através de pedidos HTTP POST para:

`/plugins/NSt8bHTg/NSt8bHTg.jsp`

A web shell aceitava comandos através do parâmetro `cmd` em dados URL-encoded.

O primeiro comando observado foi:

```text
cmd=ls
```

O pedido foi observado em:

`2024-06-30 08:03:57`

Isto forneceu evidência de que o atacante estava ativamente a utilizar a web shell implementada para executar comandos no ambiente comprometido.

Pedidos adicionais à mesma web shell continham outros comandos associados a atividade de pós-exploração, incluindo manipulação de ficheiros e uma tentativa de container escape. Estas ações são analisadas nas secções seguintes.

**Método de investigação:**

Depois de identificar uma web shell:

1. Identificar o URI utilizado para aceder à web shell.
2. Filtrar tráfego subsequente procurando pedidos direcionados a esse URI.
3. Inspecionar parâmetros e bodies dos pedidos procurando comandos enviados.
4. Registar timestamps para reconstruir a timeline do ataque.
5. Analisar cada comando para determinar o seu objetivo e potencial impacto.
6. Inspecionar as respostas correspondentes, quando disponíveis, para determinar se a execução foi bem-sucedida.
7. Utilizar o URI da web shell, o endereço IP do atacante e os artefactos relacionados como pivots para identificar atividade adicional.

## 6. Manipulação de Ficheiro de Credenciais

Durante a atividade de pós-exploração, o atacante utilizou a web shell para modificar um ficheiro contendo dados de credenciais.

Foi observado o seguinte comando:

```bash
bash -c 'echo "username:al14m,password:youarecompromised" > /tmp/Creds.txt'
```

O comando invoca Bash e utiliza `echo` para escrever um novo par de username e password em:

`/tmp/Creds.txt`

O operador de redirecionamento `>` sobrescreve o ficheiro de destino com o conteúdo fornecido.

Esta atividade demonstra que o atacante conseguia manipular ficheiros no ambiente comprometido através de comandos executados pela web shell.

**Método de investigação:**

Ao analisar comandos associados à manipulação de ficheiros:

1. Identificar o interpretador de comandos e o comando executado.
2. Identificar os caminhos do filesystem referenciados pelo comando.
3. Examinar operadores de redirecionamento como `>`, `>>`, `<` e pipes (`|`).
4. Determinar se a ação lê, cria, sobrescreve, acrescenta, move ou elimina dados.
5. Registar credenciais, nomes de ficheiros, paths ou outros artefactos relevantes para a investigação.
6. Correlacionar o comando com atividade subsequente para determinar como os dados modificados foram utilizados.

## 7. Tentativa de Container Escape

Durante atividade posterior de pós-exploração, o atacante tentou escapar do ambiente contentorizado e obter acesso ao host subjacente.

Foi observado o seguinte comando submetido através da web shell:

```bash
docker run --rm -it -v /:/host ubuntu chroot /host
```

O comando tenta iniciar um novo container Ubuntu enquanto monta o filesystem raiz (`/`) do host Docker dentro do container em `/host`.

A operação `chroot /host` tenta posteriormente alterar o diretório raiz aparente do processo para o filesystem do host montado.

Caso tivesse sucesso, esta técnica poderia permitir a um atacante com privilégios Docker suficientes aceder e modificar ficheiros no host subjacente, em vez de permanecer restrito ao ambiente contentorizado original.

A evidência disponível indica uma tentativa de container escape; não foi confirmado acesso bem-sucedido ao host subjacente.

**Método de investigação:**

Ao investigar uma possível atividade de container escape:

1. Identificar comandos que interagem com runtimes de containers, como Docker.
2. Inspecionar volume mounts (`-v` ou `--volume`) procurando acesso a paths sensíveis do host.
3. Procurar mounts que exponham o filesystem raiz do host (`/`), o Docker socket ou outros recursos privilegiados.
4. Identificar comandos como `chroot` que possam ser utilizados para operar dentro de um filesystem do host montado.
5. Determinar os privilégios necessários para o comando ter sucesso.
6. Correlacionar atividade subsequente com acesso ao nível do host para determinar se o escape foi bem-sucedido.

## Indicadores de Comprometimento

Os seguintes indicadores e artefactos foram identificados durante a investigação:

| Tipo | Indicador | Contexto |
|---|---|---|
| Endereço IP | `23.158.56.196` | IP de origem associado à atividade HTTP maliciosa observada |
| Username | `c91oyemw` | Conta TeamCity criada com privilégios `SYSTEM_ADMIN` |
| Ficheiro | `NSt8bHTg.zip` | Arquivo de plugin malicioso enviado para o TeamCity |
| Ficheiro | `NSt8bHTg.jsp` | Web shell JSP implementada através do plugin malicioso |
| URI | `/plugins/NSt8bHTg/NSt8bHTg.jsp` | Endpoint utilizado para interagir com a web shell |
| Parâmetro | `cmd` | Parâmetro HTTP utilizado para enviar comandos do sistema operativo |
| Caminho de ficheiro | `/tmp/Creds.txt` | Ficheiro com dados de credenciais modificado durante a pós-exploração |

## Mapeamento MITRE ATT&CK

O comportamento observado do atacante foi mapeado para o framework MITRE ATT&CK nos casos em que existia evidência suficiente.

| Técnica | ID | Atividade Observada |
|---|---|---|
| Stored Data Manipulation | `T1565.001` | O atacante sobrescreveu dados de credenciais armazenados em `/tmp/Creds.txt` utilizando um comando executado através da web shell |

Mapeamentos ATT&CK adicionais poderão aplicar-se a outros comportamentos observados, incluindo a utilização da web shell e atividade relacionada com containers. Estes mappings não foram incluídos sem validação adicional.

> Os mapeamentos MITRE ATT&CK devem descrever comportamentos observados do atacante e não ser atribuídos apenas com base em ferramentas, nomes de ficheiros ou suposições.

## Conclusão

A investigação identificou uma sequência de atividade maliciosa direcionada a um servidor JetBrains TeamCity vulnerável.

A análise do tráfego de rede revelou atividade consistente com a exploração de uma vulnerabilidade de bypass de autenticação que afetava o TeamCity 2023.11.3. Após o comprometimento inicial, o atacante criou uma conta TeamCity privilegiada com a role `SYSTEM_ADMIN` e fez upload de um plugin malicioso contendo uma web shell JSP.

A web shell foi posteriormente utilizada para executar comandos do sistema operativo, manipular dados de credenciais armazenados no ambiente comprometido e tentar aceder ao host subjacente a partir do ambiente contentorizado.

Embora o atacante tenha demonstrado um nível significativo de controlo sobre o ambiente TeamCity comprometido, a evidência disponível não confirmou que a tentativa de container escape tenha resultado em acesso ao nível do host.

Esta investigação demonstra como a análise de tráfego de rede pode ser utilizada para reconstruir uma cadeia de ataque através da correlação de pedidos HTTP, comportamento da aplicação, artefactos enviados, execução de comandos e timestamps.

## Lições Aprendidas

Esta investigação reforçou vários princípios que podem ser aplicados em futuras investigações de segurança:

- Começar pela questão que está a ser investigada e transformá-la numa hipótese antes de escolher filtros ou ferramentas.
- Utilizar indicadores conhecidos como pivots para reduzir o âmbito da investigação e reconstruir atividade relacionada.
- Construir timelines para compreender a sequência das ações do atacante, em vez de analisar eventos isoladamente.
- Tratar pedidos HTTP como evidência de ações tentadas e correlacioná-los com respostas do servidor ou comportamento subsequente sempre que possível.
- Quando é identificado um artefacto suspeito, como uma web shell, utilizar o seu URI, IP de origem, parâmetros e timestamps como pivots para descobrir atividade adicional.
- Distinguir evidência observada de inferência do analista e evitar afirmar exploração ou escalada de privilégios bem-sucedida sem evidência que suporte essa conclusão.
- Registar filtros, comandos, indicadores, timestamps e decisões de investigação durante a análise, em vez de tentar reconstruí-los posteriormente.
- Mapear comportamentos para MITRE ATT&CK apenas quando a atividade observada suporta a técnica.

---

## Disclaimer

Esta investigação foi realizada num ambiente de treino controlado para fins educativos e de segurança defensiva. Os indicadores e credenciais apresentados neste relatório têm origem no ambiente de laboratório e não representam sistemas de produção.
