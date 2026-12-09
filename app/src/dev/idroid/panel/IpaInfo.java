package dev.idroid.panel;

import android.content.Context;
import android.net.Uri;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.xml.parsers.DocumentBuilderFactory;

/** What an IPA's Info.plist says of the app inside it. */
final class IpaInfo {
    final String name;
    final String bundleId;
    final String version;
    final boolean iphone;
    final boolean ipad;

    private IpaInfo(String name, String bundleId, String version, boolean iphone, boolean ipad) {
        this.name = name;
        this.bundleId = bundleId;
        this.version = version;
        this.iphone = iphone;
        this.ipad = ipad;
    }

    /** Reads the first Payload/*.app/Info.plist of the IPA, or null where it cannot be read. */
    static IpaInfo read(Context context, Uri uri) {
        try (InputStream raw = context.getContentResolver().openInputStream(uri)) {
            if (raw == null) return null;
            ZipInputStream zip = new ZipInputStream(new BufferedInputStream(raw, 1 << 16));
            for (ZipEntry entry; (entry = zip.getNextEntry()) != null; ) {
                String name = entry.getName();
                if (entry.isDirectory() || !name.startsWith("Payload/") || !name.endsWith(".app/Info.plist")) continue;
                return fromPlist(plist(readAll(zip)));
            }
        } catch (IOException | RuntimeException e) {
            return null;
        }
        return null;
    }


    /** Reads Payload-free form: the Info.plist of an unpacked .app directory. */
    static IpaInfo readApp(File app) {
        File file = new File(app, "Info.plist");
        try (InputStream in = new FileInputStream(file)) {
            return fromPlist(plist(readAll(in)));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static IpaInfo fromPlist(Map<String, Object> plist) {
        if (plist == null) return null;
        Object shown = plist.get("CFBundleDisplayName");
        if (!(shown instanceof String)) shown = plist.get("CFBundleName");
        if (!(shown instanceof String)) shown = plist.get("CFBundleExecutable");
        boolean iphone = false, ipad = false;
        Object families = plist.get("UIDeviceFamily");
        if (families instanceof List) {
            for (Object family : (List<?>) families) {
                if (!(family instanceof Number)) continue;
                int value = ((Number) family).intValue();
                iphone |= value == 1;
                ipad |= value == 2;
            }
        } else {
            iphone = true;  // an absent family list is an iPhone app
        }
        return new IpaInfo((String) shown, string(plist.get("CFBundleIdentifier")),
                string(plist.get("CFBundleShortVersionString")), iphone, ipad);
    }

    private static String string(Object value) {
        return value instanceof String ? (String) value : null;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buffer = new byte[1 << 15];
        for (int n; (n = in.read(buffer)) > 0; ) all.write(buffer, 0, n);
        return all.toByteArray();
    }

    private static Map<String, Object> plist(byte[] data) {
        if (data.length >= 8 && new String(data, 0, 8, StandardCharsets.US_ASCII).equals("bplist00")) {
            Object root = BinaryPlist.read(data);
            return root instanceof Map ? castMap(root) : null;
        }
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setExpandEntityReferences(false);
            factory.setXIncludeAware(false);
            try {
                factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
                factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
                factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            } catch (Exception ignored) {
                // Android's built-in parser does not know every Xerces feature; the two
                // factory switches above still keep entities unexpanded where it does not.
            }
            Document document = factory.newDocumentBuilder()
                    .parse(new InputSource(new ByteArrayInputStream(data)));
            Element rootElement = document.getDocumentElement();
            NodeList children = rootElement.getElementsByTagName("dict");
            if (children.getLength() == 0) return null;
            return xmlDict(children.item(0));
        } catch (Exception e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object object) {
        return (Map<String, Object>) object;
    }

    /** The small plist vocabulary Apple writes in an app's Info.plist. */
    private static final class BinaryPlist {
        private final byte[] data;
        private long[] offsets;
        private int referenceSize;

        private BinaryPlist(byte[] data) {
            this.data = data;
        }

        static Object read(byte[] data) {
            try {
                return new BinaryPlist(data).read();
            } catch (RuntimeException e) {
                return null;
            }
        }

        private Object read() {
            if (data.length < 40) return null;
            int trailer = data.length - 32;
            int offsetSize = data[trailer + 6] & 0xff;
            referenceSize = data[trailer + 7] & 0xff;
            long count = unsigned(trailer + 8, 8);
            long root = unsigned(trailer + 16, 8);
            long table = unsigned(trailer + 24, 8);
            if (offsetSize < 1 || offsetSize > 8 || referenceSize < 1 || referenceSize > 8
                    || count > Integer.MAX_VALUE || table + count * offsetSize > data.length) return null;
            offsets = new long[(int) count];
            for (int i = 0; i < count; i++) offsets[i] = unsigned((int) table + i * offsetSize, offsetSize);
            return object((int) root);
        }

        private Object object(int index) {
            if (index < 0 || index >= offsets.length) return null;
            Cursor cursor = new Cursor((int) offsets[index]);
            int marker = cursor.byteAt();
            int kind = marker >> 4, info = marker & 15;
            if (kind == 0) {
                if (info == 8) return Boolean.FALSE;
                if (info == 9) return Boolean.TRUE;
                return null;
            }
            if (kind == 1) return signed(cursor.take(1 << info), 1 << info);
            if (kind == 2) {
                cursor.take(1 << info);
                return null;
            }
            if (kind == 3 || kind == 4 || kind == 0xC || kind == 0xE || kind == 0xF) {
                long length = length(cursor, info);
                cursor.take((int) length);
                return null;
            }
            if (kind == 5) {
                long length = length(cursor, info);
                return new String(data, cursor.take((int) length), (int) length, StandardCharsets.US_ASCII);
            }
            if (kind == 6) {
                long length = length(cursor, info);
                return new String(data, cursor.take((int) length * 2), (int) length * 2, StandardCharsets.UTF_16BE);
            }
            if (kind == 8) {
                long length = length(cursor, info);
                cursor.take((int) length * referenceSize);
                return null;
            }
            if (kind == 0xA) {
                long length = length(cursor, info);
                ArrayList<Object> out = new ArrayList<>((int) length);
                for (int i = 0; i < length; i++) out.add(object(reference(cursor)));
                return out;
            }
            if (kind == 0xD) {
                long length = length(cursor, info);
                int[] keys = new int[(int) length];
                for (int i = 0; i < length; i++) keys[i] = reference(cursor);
                HashMap<String, Object> out = new HashMap<>((int) length * 2);
                for (int key : keys) {
                    Object name = object(key);
                    Object value = object(reference(cursor));
                    if (name instanceof String) out.put((String) name, value);
                }
                return out;
            }
            return null;
        }

        private long length(Cursor cursor, int info) {
            if (info != 15) return info;
            int marker = cursor.byteAt();
            if ((marker >> 4) != 1) return 0;
            int bytes = 1 << (marker & 15);
            long value = 0;
            for (int i = 0; i < bytes; i++) value = (value << 8) | cursor.byteAt();
            return value;
        }

        private int reference(Cursor cursor) {
            int value = 0;
            for (int i = 0; i < referenceSize; i++) value = (value << 8) | cursor.byteAt();
            return value;
        }

        private long unsigned(int offset, int bytes) {
            long value = 0;
            for (int i = 0; i < bytes; i++) value = (value << 8) | (data[offset + i] & 0xffL);
            return value;
        }

        private long signed(int offset, int bytes) {
            long value = unsigned(offset, bytes);
            int bits = bytes * 8;
            if (bits < 64 && (value & (1L << (bits - 1))) != 0) value -= 1L << bits;
            return value;
        }

        private final class Cursor {
            private int at;

            Cursor(int at) {
                this.at = at;
            }

            int byteAt() {
                return data[at++] & 0xff;
            }

            int take(int length) {
                int start = at;
                at += length;
                return start;
            }
        }
    }

    private static Map<String, Object> xmlDict(Node dict) {
        HashMap<String, Object> out = new HashMap<>();
        NodeList nodes = dict.getChildNodes();
        String key = null;
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (node.getNodeType() != Node.ELEMENT_NODE) continue;
            String type = node.getNodeName();
            if ("key".equals(type)) {
                key = node.getTextContent();
                continue;
            }
            if (key == null) continue;
            if ("string".equals(type)) out.put(key, node.getTextContent());
            else if ("integer".equals(type)) out.put(key, Long.valueOf(node.getTextContent().trim()));
            else if ("true".equals(type)) out.put(key, Boolean.TRUE);
            else if ("false".equals(type)) out.put(key, Boolean.FALSE);
            else if ("array".equals(type)) out.put(key, xmlArray(node));
            else if ("dict".equals(type)) out.put(key, xmlDict(node));
            key = null;
        }
        return out;
    }

    private static List<Object> xmlArray(Node array) {
        ArrayList<Object> out = new ArrayList<>();
        NodeList nodes = array.getChildNodes();
        for (int i = 0; i < nodes.getLength(); i++) {
            Node node = nodes.item(i);
            if (node.getNodeType() != Node.ELEMENT_NODE) continue;
            String type = node.getNodeName();
            if ("integer".equals(type)) out.add(Long.valueOf(node.getTextContent().trim()));
            else if ("string".equals(type)) out.add(node.getTextContent());
        }
        return out;
    }
}
