package io.paymos.jmeter;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal test-only RFC 8259 JSON parser used by conformance and catalog tests so the main plugin
 * JAR remains completely free of JSON library code or third-party dependencies.
 */
final class TestJson {

    private TestJson() {
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> parseObject(String json) {
        Object parsed = new Parser(json).parseRoot();
        if (!(parsed instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("Expected JSON object.");
        }
        return (Map<String, Object>) parsed;
    }

    static String getString(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v instanceof String s ? s : null;
    }

    static Long getLong(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v instanceof Long l) {
            return l;
        }
        if (v instanceof Integer i) {
            return i.longValue();
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> getObject(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v instanceof Map<?, ?> ? (Map<String, Object>) v : null;
    }

    @SuppressWarnings("unchecked")
    static List<Object> getArray(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v instanceof List<?> ? (List<Object>) v : null;
    }

    static Object getPath(Object root, String... path) {
        Object cur = root;
        for (String segment : path) {
            if (!(cur instanceof Map<?, ?> m) || !m.containsKey(segment)) {
                return null;
            }
            cur = m.get(segment);
        }
        return cur;
    }

    private static final class Parser {
        private final String src;
        private final int len;
        private int pos;

        Parser(String src) {
            this.src = src;
            this.len = src.length();
        }

        Object parseRoot() {
            skipWs();
            Object val = parseValue();
            skipWs();
            if (pos != len) {
                throw new IllegalArgumentException("Trailing JSON content at " + pos);
            }
            return val;
        }

        private Object parseValue() {
            skipWs();
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObject();
                case '[' -> parseArray();
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> parseNumber();
            };
        }

        private Map<String, Object> parseObject() {
            pos++;
            skipWs();
            Map<String, Object> map = new LinkedHashMap<>();
            if (src.charAt(pos) == '}') {
                pos++;
                return Collections.unmodifiableMap(map);
            }
            while (true) {
                skipWs();
                String key = parseString();
                skipWs();
                if (src.charAt(pos++) != ':') {
                    throw new IllegalArgumentException("Expected ':' at " + pos);
                }
                map.put(key, parseValue());
                skipWs();
                char next = src.charAt(pos++);
                if (next == '}') {
                    return Collections.unmodifiableMap(map);
                }
                if (next != ',') {
                    throw new IllegalArgumentException("Expected ',' or '}' at " + pos);
                }
            }
        }

        private List<Object> parseArray() {
            pos++;
            skipWs();
            List<Object> list = new ArrayList<>();
            if (src.charAt(pos) == ']') {
                pos++;
                return Collections.unmodifiableList(list);
            }
            while (true) {
                list.add(parseValue());
                skipWs();
                char next = src.charAt(pos++);
                if (next == ']') {
                    return Collections.unmodifiableList(list);
                }
                if (next != ',') {
                    throw new IllegalArgumentException("Expected ',' or ']' at " + pos);
                }
            }
        }

        private String parseString() {
            if (src.charAt(pos++) != '"') {
                throw new IllegalArgumentException("Expected '\"' at " + pos);
            }
            StringBuilder sb = new StringBuilder();
            while (pos < len) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            String hex = src.substring(pos, pos + 4);
                            pos += 4;
                            sb.append((char) Integer.parseInt(hex, 16));
                        }
                        default -> throw new IllegalArgumentException("Bad escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string.");
        }

        private Number parseNumber() {
            int start = pos;
            if (src.charAt(pos) == '-') {
                pos++;
            }
            boolean frac = false;
            while (pos < len) {
                char c = src.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    frac = true;
                    pos++;
                } else {
                    break;
                }
            }
            String token = src.substring(start, pos);
            return frac ? new BigDecimal(token) : Long.parseLong(token);
        }

        private Object parseLiteral(String lit, Object val) {
            if (!src.startsWith(lit, pos)) {
                throw new IllegalArgumentException("Expected " + lit + " at " + pos);
            }
            pos += lit.length();
            return val;
        }

        private void skipWs() {
            while (pos < len) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }
    }
}
