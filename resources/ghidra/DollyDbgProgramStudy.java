// Exports a bounded descriptive inventory after headless auto-analysis.
import java.nio.file.Files;
import java.nio.file.Path;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.SourceType;

public class DollyDbgProgramStudy extends HeadlessScript {
    private static String bounded(String value, int limit) {
        return value.length() <= limit ? value : value.substring(0, limit - 1) + "…";
    }

    @Override
    public void run() throws Exception {
        JsonObject report = new JsonObject();
        report.addProperty("format", currentProgram.getExecutableFormat());
        report.addProperty("language", currentProgram.getLanguageID().toString());
        report.addProperty("analysis_timed_out", analysisTimeoutOccurred());
        JsonArray libraries = new JsonArray();
        String[] names = currentProgram.getExternalManager().getExternalLibraryNames();
        for (String name : names) {
            if (name.equals("<EXTERNAL>")) continue;
            if (libraries.size() == 32) break;
            libraries.add(bounded(name, 100));
        }
        report.add("library_sample", libraries);
        JsonArray imports = new JsonArray();
        FunctionIterator external = currentProgram.getFunctionManager().getExternalFunctions();
        while (external.hasNext() && imports.size() < 48) {
            imports.add(bounded(external.next().getName(), 100));
        }
        report.add("import_sample", imports);

        JsonArray index = new JsonArray();
        int total = 0;
        int thunks = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            ++total;
            if (f.isThunk()) ++thunks;
            if (index.size() >= 8192) continue;
            JsonObject row = new JsonObject();
            row.addProperty("id", "#" + total);
            row.addProperty("name", bounded(f.getName(), 200));
            row.addProperty("qualified_name", bounded(f.getName(true), 256));
            row.addProperty("generated_name", f.getSymbol().getSource() == SourceType.DEFAULT);
            row.addProperty("body_location", "in this binary");
            row.addProperty("body_bytes", f.getBody().getNumAddresses());
            long offset = f.getEntryPoint().getOffset() - currentProgram.getImageBase().getOffset();
            if (offset >= 0) row.addProperty("module_offset", offset);
            row.addProperty("thunk", f.isThunk());
            if (f.getSignatureSource() != SourceType.DEFAULT) {
                row.addProperty("prototype", bounded(f.getPrototypeString(true, false), 512));
                row.addProperty("prototype_origin", f.getSignatureSource() == SourceType.IMPORTED
                    ? "type information loaded by Ghidra" : f.getSignatureSource().getDisplayString());
            }
            index.add(row);
        }
        report.addProperty("function_count", total);
        report.addProperty("count_scope", "functions with a body inside this file, including local thunks");
        report.addProperty("local_thunk_count", thunks);
        report.add("index", index);
        Files.writeString(Path.of(getScriptArgs()[0]), report.toString());
    }
}
