// The desktop JVM jar (Linux x86_64). It carries the native library, so the
// network tests run against the same code the Android library compiles.
plugins {
    kotlin("jvm")
}

group = "dev.latchet"
version = "0.1.2"

base.archivesName.set("latchet-jvm")

sourceSets {
    main {
        kotlin.srcDir("../shared/src/main/kotlin")
        // bindings/kotlin/native/build.sh --jvm puts the library here.
        resources.srcDir("../build/native-jvm")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

// The programs the memory scenario measures (lab/memory): the library probe and
// its control. They are compiled apart from the jar so they never ship in it.
val memory: SourceSet by sourceSets.creating {
    kotlin.srcDir("../lab/memory")
    compileClasspath += sourceSets.main.get().output + configurations.runtimeClasspath.get()
    runtimeClasspath += output + compileClasspath
}

tasks.register<Jar>("memoryJar") {
    archiveBaseName.set("memory-probe")
    from(memory.output)
}

// Everything the probe runs with in one directory: java -cp 'build/memory-dist/*'.
tasks.register<Sync>("memoryDist") {
    from(tasks.jar, tasks.named("memoryJar"), configurations.runtimeClasspath)
    into(layout.buildDirectory.dir("memory-dist"))
}

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
    // The network tests read their settings from the environment.
    environment(System.getenv().filterKeys { it.startsWith("LATCHET_") })
    testLogging {
        events("passed", "failed", "skipped")
        showStandardStreams = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
