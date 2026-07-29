# Investigação de Comprometimento do TeamCity

## Resumo Executivo

Uma investigação de tráfego de rede identificou o comprometimento de um servidor JetBrains TeamCity vulnerável.

A análise da captura de tráfego revelou que o atacante explorou uma vulnerabilidade de bypass de autenticação que afetava o TeamCity 2023.11.3. Após o comprometimento inicial, o atacante criou uma conta de utilizador privilegiada, instalou uma web shell JSP para estabelecer acesso persistente e utilizou-a para executar comandos no servidor comprometido.

A análise posterior revelou a manipulação de um ficheiro contendo credenciais e uma tentativa, sem sucesso, de escapar do ambiente contentorizado e obter acesso ao sistema anfitrião.

A investigação permitiu reconstruir a sequência do ataque, desde a exploração inicial até às atividades de pós-exploração, através da análise de tráfego de rede no Wireshark e do mapeamento dos comportamentos relevantes do atacante para o framework MITRE ATT&CK.

