repositories {
    mavenCentral()
}

val bcprov by configurations.creating

dependencies {
    add(bcprov.name, "org.bouncycastle:bcprov-lts8on:2.73.14")
}

tasks.register<Copy>("resolveBcprov") {
    from(bcprov)
    into(layout.buildDirectory.dir("resolved"))
}
