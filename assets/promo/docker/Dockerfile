# A tiny Linux desktop to record the real app: Xvfb + openbox + a terminal +
# zenity (the dialog backend qbit-vault picks on a Linux desktop) + xdotool +
# ffmpeg (x11grab). No qbit-vault inside: the binary is mounted at run time.
# Ubuntu 22.04 on purpose: zenity 3.44 (GTK 3), the dialog helper of Debian 12,
# Ubuntu 22.04 and most desktops that ship one. (zenity 4.0.1 of 24.04 drops the
# underscores of a --text, so a name like OPENAI_API_KEY reads OPENAIAPIKEY.)
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      xvfb openbox xfce4-terminal zenity xdotool wmctrl x11-utils x11-xserver-utils xauth \
      ffmpeg openssh-client dbus-x11 jq imagemagick feh procps ca-certificates \
      fonts-jetbrains-mono fonts-inter fonts-dejavu-core adwaita-icon-theme gnome-themes-extra \
      libgl1-mesa-dri libgtk-3-bin librsvg2-common gnome-themes-extra \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 -s /bin/bash ubuntu
COPY zenity-shim /usr/local/share/zenity-shim
RUN mv /usr/bin/zenity /usr/bin/zenity.real && install -m 0755 /usr/local/share/zenity-shim /usr/bin/zenity
USER ubuntu
WORKDIR /home/ubuntu
