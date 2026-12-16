// Fabrique les bases de resources/functionid à partir de celles de Ghidra (Ghidra/Features/FunctionID/data/*.fidbf).
//
//   java -cp "$(find /opt/ghidra/Ghidra -name '*.jar' | tr '\n' ':')" BuildFunctionId.java <dossier des .fidbf> <dossier de sortie>
//
// Les versions de Visual Studio d'un même processeur sont réunies : une fonction identique dans plusieurs d'entre elles
// n'est gardée qu'une fois, avec la liste des bibliothèques. Ghidra ne garde des appels entre fonctions que des clés
// (identifiant de l'une × nombre premier, ou exclusif empreinte de l'autre) ; elles sont retrouvées une à une pour
// pouvoir suivre cette réunion. Format : voir FunctionLibrary dans src/decompiler/functionid.cpp.
import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;
import db.buffers.LocalBufferFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.IntStream;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

public class BuildFunctionId {
    static final long PRIME = 0x100000001b3L;
    static final String[] VERSIONS = { "vsOlder", "vs2012", "vs2015", "vs2017", "vs2019" };

    record Key(long full, int units, long specific, int constants, String name, int flags) {}

    static class Entry {
        final Key key;
        int libraries;
        final TreeSet<Long> callees = new TreeSet<>(Long::compareUnsigned), callers = new TreeSet<>(Long::compareUnsigned);
        Entry(Key key) { this.key = key; }
    }

    public static void main(String[] args) throws Exception {
        for (String cpu : new String[] { "x64", "x86" }) {
            Map<Key, Entry> entries = new HashMap<>();
            List<String> libraries = new ArrayList<>();
            for (String version : VERSIONS) read(new File(args[0], version + "_" + cpu + ".fidbf"), entries, libraries);
            byte[] data = write(entries.values(), libraries);
            Path out = Path.of(args[1], "visualstudio-" + cpu + ".fid");
            Files.write(out, compressed(data));
            System.out.printf("%s : %d fonctions, %d bibliothèques, %d octets (%d compressés)%n", out, entries.size(), libraries.size(), data.length,
                Files.size(out));
        }
    }

    static Set<Long> keys(Table t) throws IOException {
        Set<Long> out = new HashSet<>();
        for (RecordIterator it = t.iterator(); it.hasNext();) out.add(it.next().getKey());
        return out;
    }

    static void read(File file, Map<Key, Entry> entries, List<String> libraries) throws Exception {
        DBHandle db = new DBHandle(new LocalBufferFile(file, true));
        Map<Long, String> strings = new HashMap<>();
        Map<Long, Integer> numbers = new HashMap<>();
        List<DBRecord> functions = new ArrayList<>();
        Set<Long> superior = null, inferior = null;
        for (Table t : db.getTables()) {
            String name = t.getName();
            if (name.startsWith("Superior")) superior = keys(t);
            else if (name.startsWith("Inferior")) inferior = keys(t);
            else if (name.startsWith("Strings"))
                for (RecordIterator it = t.iterator(); it.hasNext();) {
                    DBRecord r = it.next();
                    strings.put(r.getKey(), r.getString(0));
                }
            else if (name.startsWith("Libraries"))
                for (RecordIterator it = t.iterator(); it.hasNext();) {
                    DBRecord r = it.next();
                    numbers.put(r.getKey(), libraries.size());
                    libraries.add(r.getString(0) + " " + r.getString(1) + " " + r.getString(2));
                }
            else if (name.startsWith("Functions"))
                for (RecordIterator it = t.iterator(); it.hasNext();) functions.add(it.next());
        }
        db.close();
        int n = functions.size();
        long[] mixed = new long[n];
        Entry[] entry = new Entry[n];
        Set<Long> distinct = new HashSet<>();
        for (int i = 0; i < n; ++i) {
            DBRecord r = functions.get(i);
            Key k = new Key(r.getLongValue(1), r.getShortValue(0) & 0xffff, r.getLongValue(3), r.getByteValue(2) & 0xff,
                strings.get(r.getLongValue(5)), r.getByteValue(8) & 0xff);
            entry[i] = entries.computeIfAbsent(k, Entry::new);
            entry[i].libraries |= 1 << numbers.get(r.getLongValue(4));
            mixed[i] = r.getKey() * PRIME;
            distinct.add(k.full());
        }
        long[] hashes = distinct.stream().mapToLong(Long::longValue).toArray();
        long a = pairs(mixed, hashes, superior, (i, h) -> { synchronized (entry[i]) { entry[i].callees.add(h); } });
        long b = pairs(mixed, hashes, inferior, (i, h) -> { synchronized (entry[i]) { entry[i].callers.add(h); } });
        System.out.printf("%s : %d fonctions, appels %d / %d, appelants %d / %d%n", file.getName(), n, a, superior.size(), b, inferior.size());
    }

    interface Found { void pair(int function, long hash); }

    // Toutes les paires (fonction, empreinte) dont la clé figure dans la table.
    static long pairs(long[] mixed, long[] hashes, Set<Long> wanted, Found found) {
        final int bits = 27; // filtre : une place sur quelques centaines est prise
        long[] filter = new long[1 << (bits - 6)];
        for (long k : wanted) {
            int slot = (int) (k >>> (64 - bits));
            filter[slot >>> 6] |= 1L << slot;
        }
        return IntStream.range(0, mixed.length).parallel().mapToLong(i -> {
            long count = 0, m = mixed[i];
            for (long h : hashes) {
                long k = m ^ h;
                int slot = (int) (k >>> (64 - bits));
                if ((filter[slot >>> 6] >>> slot & 1) != 0 && wanted.contains(k)) {
                    found.pair(i, h);
                    ++count;
                }
            }
            return count;
        }).sum();
    }

    static class Out extends ByteArrayOutputStream {
        void number(long v, int bytes) { for (int i = 0; i < bytes; ++i) write((int) (v >>> (8 * i))); }
        void varint(long v) {
            for (; (v & ~0x7fL) != 0; v >>>= 7) write((int) (v & 0x7f | 0x80));
            write((int) v);
        }
        void text(String s) { writeBytes(s.getBytes(StandardCharsets.UTF_8)); write(0); }
    }

    static byte[] write(Collection<Entry> all, List<String> libraries) {
        List<Entry> list = new ArrayList<>(all);
        list.sort(Comparator.<Entry>comparingLong(e -> e.key.full() ^ Long.MIN_VALUE).thenComparing(e -> e.key.name())
            .thenComparingInt(e -> e.key.units()).thenComparingLong(e -> e.key.specific()).thenComparingInt(e -> e.key.constants())
            .thenComparingInt(e -> e.key.flags()));
        List<String> names = new ArrayList<>(new TreeSet<>(list.stream().map(e -> e.key.name()).toList()));
        Map<String, Integer> nameIndex = new HashMap<>();
        for (int i = 0; i < names.size(); ++i) nameIndex.put(names.get(i), i);
        List<Long> hashes = new ArrayList<>();
        Map<Long, Integer> hashIndex = new HashMap<>();
        for (Entry e : list)
            if (hashIndex.putIfAbsent(e.key.full(), hashes.size()) == null) hashes.add(e.key.full());

        Out out = new Out();
        out.writeBytes("DDFID1\n\0".getBytes(StandardCharsets.US_ASCII));
        for (int n : new int[] { libraries.size(), names.size(), hashes.size(), list.size() }) out.number(n, 4);
        for (String s : libraries) out.text(s);
        for (String s : names) out.text(s);
        long before = 0;
        for (long h : hashes) { out.varint(h - before); before = h; }
        // Colonne par colonne : elles se compressent mieux ainsi.
        before = -1;
        for (Entry e : list) { int h = hashIndex.get(e.key.full()); out.varint(h - before); before = h; }
        for (int b = 0; b < 3; ++b) for (Entry e : list) out.write(nameIndex.get(e.key.name()) >>> (8 * b));
        for (int b = 0; b < 2; ++b) for (Entry e : list) out.write(e.key.units() >>> (8 * b));
        for (int b = 0; b < 3; ++b) for (Entry e : list) out.write(e.libraries >>> (8 * b));
        for (Entry e : list) out.write(e.key.constants());
        for (Entry e : list) out.write(e.key.flags());
        for (Entry e : list) out.number(e.key.specific(), 4);
        for (Entry e : list) relation(out, e.callees, hashIndex);
        for (Entry e : list) relation(out, e.callers, hashIndex);
        return out.toByteArray();
    }

    static void relation(Out out, Set<Long> related, Map<Long, Integer> index) {
        out.varint(related.size());
        long before = 0;
        for (int i : related.stream().map(index::get).sorted().toList()) { out.varint(i - before); before = i; }
    }

    static byte[] compressed(byte[] data) throws IOException { // forme attendue par qUncompress
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int shift = 24; shift >= 0; shift -= 8) out.write(data.length >>> shift);
        try (DeflaterOutputStream z = new DeflaterOutputStream(out, new Deflater(9))) { z.write(data); }
        return out.toByteArray();
    }
}
