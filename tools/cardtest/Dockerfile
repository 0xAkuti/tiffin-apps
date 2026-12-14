# pcscd with vsmartcard's virtual reader, and the programs that use smart cards: tiffin-vicc
# plugs the Tiffin applets in, so GnuPG, OpenSC and OpenSSH test them as they would a Dabao.
FROM debian:trixie-slim
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends pcscd vsmartcard-vpcd gnupg scdaemon opensc openssh-client openssl python3 procps \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m tester
COPY pinentry gpgdrive.py openpgp.sh piv.sh pages.sh /cardtest/
