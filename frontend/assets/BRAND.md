Ghost Protocol – logopakke
==========================

overview.png viser alle filene samlet.

Navn
  «dark»  = laget for mørk bakgrunn (lys strek, giftgrønn aksent)
  «light» = laget for lys bakgrunn (mørk strek, mørkere grønn aksent)

Farger
  Giftgrønn, aksent på mørk bakgrunn    #A8FF3E
  Grønn, aksent på lys bakgrunn         #2F7F14
  Lys strek og tekst                    #E8EEF2
  Mørk bakgrunn / mørk strek            #0B0F14
  Slagord på mørk / lys bakgrunn        #93A1AD / #4A5560

Fonter
  Ordmerke: Space Grotesk Bold. Slagord: JetBrains Mono Regular.
  Begge er åpne fonter (SIL Open Font License 1.1).
  All tekst i filene er gjort om til kurver, så ingen fonter må være installert.

svg/  – vektor, bruk disse der det går
  ghost-protocol-mark-dark.svg                  merket, mørk bakgrunn, med glød
  ghost-protocol-mark-dark-flat.svg             samme uten glød
  ghost-protocol-mark-light.svg                 merket, lys bakgrunn
  ghost-protocol-logo-stacked-dark/-light.svg   merke + ordmerke på to linjer
  ghost-protocol-logo-stacked-tagline-*.svg     samme med slagord
  ghost-protocol-logo-horizontal-dark/-light.svg  merke + ordmerke på én linje
  ghost-protocol-app-icon.svg                   app-ikon på mørk flis
  ghost-protocol-mark-64/-32/-16-dark.svg       forenklede merker for små størrelser

  Gløden er et SVG-uskarphetsfilter på øyet og dråpen. Bruk -flat-filen, eller
  slett de to elementene med filter="url(#glow)", der filtre ikke støttes.

png/  – gjennomsiktig bakgrunn
  Merket i 1024 px, stående logo i 3x (2451 x 780), liggende logo i 4x
  (2200 x 352) og app-ikonet i 1024 px.

favicon/
  favicon.ico (16, 32, 48), favicon.svg, favicon-16/-32/-48.png,
  apple-touch-icon.png (180), icon-192.png og icon-512.png.

  <link rel="icon" href="/favicon.ico" sizes="48x48">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="/apple-touch-icon.png">
