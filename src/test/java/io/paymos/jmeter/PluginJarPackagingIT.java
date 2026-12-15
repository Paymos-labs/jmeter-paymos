package io.paymos.jmeter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import org.apache.jmeter.assertions.Assertion;
import org.apache.jmeter.gui.JMeterGUIComponent;
import org.apache.jmeter.processor.PreProcessor;
import org.junit.jupiter.api.Test;

/**
 * Post-package integration test verifying that {@code target/jmeter-paymos-1.0.0.jar} is a slim,
 * zero-third-party-runtime-dependency Apache JMeter plugin JAR matching
 * {@code docs/jmeter-plugins-entry.json}.
 */
class PluginJarPackagingIT {

    @Test
    void packagedJarIsSlimContainsLicenseNoticeAndMatchesCatalogMetadata() throws IOException, ClassNotFoundException {
        String jarPathProp = System.getProperty("paymos.jar.file");
        assertNotNull(jarPathProp, "paymos.jar.file system property must be set by maven-failsafe-plugin");
        Path jarPath = Path.of(jarPathProp);
        assertTrue(Files.isRegularFile(jarPath), "Release JAR must exist at " + jarPath);

        long sizeBytes = Files.size(jarPath);
        assertTrue(sizeBytes > 10_000 && sizeBytes < 250_000,
                "Expected slim zero-dep JMeter plugin JAR (<250 KiB), actual size: " + sizeBytes);

        Set<String> entryNames = new HashSet<>();
        try (JarFile jar = new JarFile(jarPath.toFile())) {
            Manifest manifest = jar.getManifest();
            assertNotNull(manifest);
            Attributes attrs = manifest.getMainAttributes();
            assertEquals("io.paymos.jmeter", attrs.getValue("Automatic-Module-Name"));
            assertEquals("Paymos Labs", attrs.getValue("Implementation-Vendor"));

            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                entryNames.add(name);
                if (name.endsWith(".class")) {
                    assertTrue(
                            name.startsWith("io/paymos/jmeter/"),
                            "Unexpected third-party class bundled in plugin JAR: " + name
                    );
                }
            }
        }

        assertTrue(entryNames.contains("META-INF/LICENSE"), "JAR must include META-INF/LICENSE");
        assertTrue(entryNames.contains("META-INF/NOTICE"), "JAR must include META-INF/NOTICE");

        Path catalogPath = Path.of("docs/jmeter-plugins-entry.json");
        assertTrue(Files.isRegularFile(catalogPath), "docs/jmeter-plugins-entry.json must exist");
        Map<String, Object> catalog = TestJson.parseObject(Files.readString(catalogPath, StandardCharsets.UTF_8));

        assertEquals("paymos-crypto-payments", TestJson.getString(catalog, "id"));
        assertEquals("Paymos Labs", TestJson.getString(catalog, "vendor"));
        assertEquals("https://paymos.io/docs/testing", TestJson.getString(catalog, "helpUrl"));

        String markerClass = TestJson.getString(catalog, "markerClass");
        assertNotNull(markerClass);
        assertTrue(entryNames.contains(toClassEntry(markerClass)), "markerClass missing from JAR: " + markerClass);
        Class<?> marker = Class.forName(markerClass);
        assertTrue(PreProcessor.class.isAssignableFrom(marker));

        List<Object> componentClasses = TestJson.getArray(catalog, "componentClasses");
        assertNotNull(componentClasses);
        assertEquals(6, componentClasses.size());
        for (Object item : componentClasses) {
            String className = String.valueOf(item);
            assertTrue(entryNames.contains(toClassEntry(className)), "componentClass missing from JAR: " + className);
            Class<?> cls = Class.forName(className);
            boolean validRole = PreProcessor.class.isAssignableFrom(cls)
                    || Assertion.class.isAssignableFrom(cls)
                    || JMeterGUIComponent.class.isAssignableFrom(cls);
            assertTrue(validRole, "Class is not a JMeter PreProcessor, Assertion, or GUI component: " + className);
            assertFalse(cls.isInterface(), "Component class must be concrete: " + className);
        }
    }

    private static String toClassEntry(String fqcn) {
        return fqcn.replace('.', '/') + ".class";
    }
}
