# GView in a terminal: docker run -it --rm -v <folder>:/data gview
# (see "Running in Docker" in docs/source/usage.rst)

FROM ubuntu:24.04 AS release

ARG GVIEW_VERSION=0.415.0

RUN apt-get update && \
    apt-get install -y --no-install-recommends binutils ca-certificates libsdl2-2.0-0 unzip wget

WORKDIR /download
RUN url="https://github.com/gdt050579/GView/releases/download/${GVIEW_VERSION}" && \
    zip="GView-${GVIEW_VERSION}-Linux-X64.zip" && \
    wget -q "$url/$zip" "$url/SHA256SUMS" && \
    grep " $zip\$" SHA256SUMS | sha256sum -c - && \
    unzip -q "$zip" -d /opt/gview

# the symbols are 5/6 of the release; a signature does not match a stripped file
WORKDIR /opt/gview
RUN find . -name '*.sig' -delete -o -name '*.cert' -delete -o -name '*.bundle' -delete -o -name '*.a' -delete && \
    strip GView GViewUpdater libAppCUI.so.* libGViewCore.so Types/*.tpl GenericPlugins/*.gpl

# libAppCUI.so links SDL2 for the graphical frontend, so the loader needs it in a terminal too. Its package brings the
# graphics drivers (250 MB): only the libraries that the loader asks for are taken
RUN mkdir /sdl2 && \
    ldd /usr/lib/x86_64-linux-gnu/libSDL2-2.0.so.0 | awk '$2 == "=>" { print $3 }' | xargs cp -L -t /sdl2 && \
    cp -L /usr/lib/x86_64-linux-gnu/libSDL2-2.0.so.0 /sdl2 && \
    rm -f /sdl2/libc.so.6 /sdl2/libm.so.6

# the settings of the image: always the terminal, and no update prompt (a new version is a new image)
RUN LD_LIBRARY_PATH=/sdl2 ./GView reset && \
    sed -i -e 's/^Frontend = .*/Frontend = terminal/' -e 's/^UpdateCheck = .*/UpdateCheck = false/' GView.ini && \
    grep -qx 'Frontend = terminal' GView.ini && \
    grep -qx 'UpdateCheck = false' GView.ini


FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates libstdc++6 && \
    rm -rf /var/lib/apt/lists/* && \
    userdel -r ubuntu && \
    useradd -m -u 1000 gview && \
    chmod 1777 /home/gview

COPY --from=release /sdl2 /usr/local/lib/sdl2
COPY --from=release --chown=gview:gview /opt/gview /opt/gview

# GView.ini is next to the binary: writable for any user, so that docker run --user works
RUN echo /usr/local/lib/sdl2 > /etc/ld.so.conf.d/sdl2.conf && ldconfig && \
    chmod a+rwx /opt/gview && chmod a+rw /opt/gview/GView.ini

# docker sets TERM=xterm for a terminal: 8 colors, GView uses 16. Without a UTF-8 locale the lines and the symbols of
# the interface are not drawn
ENV TERM=xterm-256color LANG=C.UTF-8 LC_ALL=C.UTF-8 HOME=/home/gview

USER gview
WORKDIR /data
ENTRYPOINT ["/opt/gview/GView"]
