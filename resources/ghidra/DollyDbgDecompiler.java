// Decompiles functions on request. Connects to the local socket given as argument, reads one offset from the image base
// (hex) per line and writes one JSON line per answer. Stays alive until the socket closes: Ghidra starts once per module.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.List;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangVariableToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.HighGlobal;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

public class DollyDbgDecompiler extends HeadlessScript {
    private long offset(Address a) {
        return a == null || !a.isMemoryAddress() || a.isExternalAddress() ? -1 : a.getOffset() - currentProgram.getImageBase().getOffset();
    }

    private JsonObject token(ClangToken t) {
        JsonObject o = new JsonObject();
        o.addProperty("s", t.getText());
        o.addProperty("k", t.getSyntaxType());
        long at = offset(t.getMinAddress());
        if (at >= 0) o.addProperty("a", at);
        long to = -1;
        if (t instanceof ClangFuncNameToken) {
            o.addProperty("f", true);
            PcodeOp op = t.getPcodeOp();
            if (op != null && op.getOpcode() == PcodeOp.CALL) to = offset(op.getInput(0).getAddress());
        } else if (t instanceof ClangVariableToken) {
            HighVariable v = t.getHighVariable();
            if (v instanceof HighGlobal) {
                Varnode n = v.getRepresentative();
                if (n != null) to = offset(n.getAddress());
            } else if (v != null) {
                o.addProperty("v", true);
                if (v.getDataType() != null) o.addProperty("t", v.getDataType().getDisplayName());
            }
        }
        if (to >= 0) o.addProperty("to", to);
        return o;
    }

    private JsonObject decompile(DecompInterface decompiler, String request) throws Exception {
        JsonObject out = new JsonObject();
        out.addProperty("request", request);
        Address at = currentProgram.getImageBase().add(Long.parseUnsignedLong(request, 16));
        Function f = currentProgram.getFunctionManager().getFunctionContaining(at);
        if (f == null) {
            out.addProperty("error", "no function");
            return out;
        }
        out.addProperty("start", offset(f.getEntryPoint()));
        out.addProperty("name", f.getName());
        JsonArray ranges = new JsonArray();
        for (AddressRange r : f.getBody()) {
            JsonArray range = new JsonArray();
            range.add(offset(r.getMinAddress()));
            range.add(offset(r.getMaxAddress()));
            ranges.add(range);
        }
        out.add("ranges", ranges);
        DecompileResults r = decompiler.decompileFunction(f, 60, monitor);
        if (!r.decompileCompleted() || r.getCCodeMarkup() == null) {
            out.addProperty("error", r.getErrorMessage().isBlank() ? "decompilation failed" : r.getErrorMessage().trim());
            return out;
        }
        JsonArray lines = new JsonArray();
        List<ClangLine> all = DecompilerUtils.toLines(r.getCCodeMarkup());
        for (ClangLine line : all) {
            JsonObject l = new JsonObject();
            l.addProperty("indent", line.getIndent());
            JsonArray tokens = new JsonArray();
            for (ClangToken t : line.getAllTokens())
                if (!t.getText().isEmpty()) tokens.add(token(t));
            l.add("tokens", tokens);
            lines.add(l);
        }
        out.add("lines", lines);
        return out;
    }

    @Override
    public void run() throws Exception {
        try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            channel.connect(UnixDomainSocketAddress.of(getScriptArgs()[0]));
            BufferedReader in = new BufferedReader(new InputStreamReader(Channels.newInputStream(channel), StandardCharsets.UTF_8));
            Writer out = new OutputStreamWriter(Channels.newOutputStream(channel), StandardCharsets.UTF_8);
            DecompInterface decompiler = new DecompInterface();
            DecompileOptions options = new DecompileOptions();
            options.grabFromProgram(currentProgram);
            options.setPRECommentIncluded(false); // only importer notes here ("Unresolved local var")
            decompiler.setOptions(options);
            decompiler.openProgram(currentProgram);
            out.write("{\"ready\":true}\n");
            out.flush();
            for (String request; (request = in.readLine()) != null; ) {
                JsonObject answer;
                try {
                    answer = decompile(decompiler, request.trim());
                } catch (Exception e) {
                    answer = new JsonObject();
                    answer.addProperty("request", request.trim());
                    answer.addProperty("error", String.valueOf(e.getMessage()));
                }
                out.write(answer.toString() + "\n");
                out.flush();
            }
            decompiler.dispose();
        }
    }
}
