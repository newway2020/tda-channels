# TDA channel check

Once a day, from GitHub's servers, this checks every server named in the free TV channel lists that TDA offers
(iptv-org, Free-TV, and the Pluto TV, Samsung TV Plus and Plex lists rebuilt daily by BuddyChewChew/app-m3u-generator, since i.mjh.nz took its own down). Each server is greeted
once over a secure connection; nothing is downloaded from it.

A server whose certificate is broken (expired, revoked, made for another name, or signed by itself), or whose name no
longer exists, is written to `status.json`. TDA reads that file and never connects to those servers from its users'
computers.

`status.json` holds fingerprints of server names (the first 16 letters of their SHA-1), not the names themselves:

- `hosts`: `c` a broken certificate, `g` the name no longer exists
- `sites`: `c` every server of the site had a broken certificate (two or more servers)

Nothing about anyone who uses TDA is sent here or kept here.
