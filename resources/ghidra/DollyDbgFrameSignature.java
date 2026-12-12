// Reads the DWARF declaration of the physical function containing one mapped code byte.
import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.format.dwarf.*;
import ghidra.app.util.bin.format.dwarf.attribs.DWARFAttributeId;
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProvider;
import ghidra.app.util.bin.format.dwarf.sectionprovider.DWARFSectionProviderFactory;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;

public class DollyDbgFrameSignature extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long offset = Long.parseUnsignedLong(args[0], 16);
        JsonObject result = inspect(offset);
        Files.writeString(Path.of(args[1]), result.toString());
    }

    private JsonObject inspect(long offset) throws Exception {
        Address pc = null;
        for (Address address : currentProgram.getMemory().locateAddressesForFileOffset(offset)) {
            if (currentProgram.getMemory().getBlock(address).isExecute()) {
                if (pc != null && !pc.equals(address)) return error("ambiguous executable mapping");
                pc = address;
            }
        }
        if (pc == null) return error("no executable mapping for the file offset");
        if (!DWARFProgram.isDWARF(currentProgram)) return error("no DWARF debug information");
        DWARFSectionProvider sections = DWARFSectionProviderFactory.createSectionProviderFor(currentProgram, monitor);
        if (sections == null) return error("no DWARF debug information");
        try (DWARFProgram dwarf = new DWARFProgram(currentProgram, new DWARFImportOptions(), sections)) {
            dwarf.init(monitor);
            for (DIEAggregate entry : dwarf.allAggregates()) {
                monitor.checkCancelled();
                if (entry.getTag() != DWARFTag.DW_TAG_subprogram) continue;
                for (DWARFRange range : DWARFFunction.getFuncBodyRanges(entry).ranges()) {
                    if (dwarf.getAddressRange(range, true).contains(pc)) return signature(dwarf, entry);
                }
            }
        }
        return error("no physical function declaration covers this instruction");
    }

    private JsonObject signature(DWARFProgram dwarf, DIEAggregate entry) {
        JsonObject result = new JsonObject();
        result.addProperty("function", entry.getName());
        result.addProperty("return_type", typeName(dwarf, entry, "void"));
        JsonArray parameters = new JsonArray();
        for (DIEAggregate param : entry.getFunctionParamList()) {
            // Compiler-supplied arguments such as C++ 'this' are implicit in a source declaration.
            if (param.getBool(DWARFAttributeId.DW_AT_artificial, false)) continue;
            JsonObject item = new JsonObject();
            item.addProperty("name", param.getName());
            item.addProperty("type", typeName(dwarf, param, "unknown"));
            parameters.add(item);
        }
        result.add("parameters", parameters);
        result.addProperty("variadic", !entry.getChildren(DWARFTag.DW_TAG_unspecified_parameters).isEmpty());
        return result;
    }

    private String typeName(DWARFProgram dwarf, DIEAggregate entry, String absent) {
        DIEAggregate ref = entry.getTypeRef();
        if (ref == null) return absent;
        return describeType(dwarf, ref, 0);
    }

    private String describeType(DWARFProgram dwarf, DIEAggregate ref, int depth) {
        if (depth >= 32) return "unknown";
        if (ref.getName() != null) return ref.getName();
        // Keep qualifiers on the level to which DWARF attaches them (T const * vs T * const).
        String suffix = switch (ref.getTag()) {
            case DW_TAG_pointer_type -> " *";
            case DW_TAG_reference_type -> " &";
            case DW_TAG_rvalue_reference_type -> " &&";
            case DW_TAG_const_type -> " const";
            case DW_TAG_volatile_type -> " volatile";
            case DW_TAG_restrict_type -> " restrict";
            default -> null;
        };
        if (suffix != null) {
            DIEAggregate inner = ref.getTypeRef();
            return (inner == null ? "void" : describeType(dwarf, inner, depth + 1)) + suffix;
        }
        DataType type = dwarf.getDwarfDTM().getDataType(ref, null);
        return type == null ? "unknown" : type.getDisplayName();
    }

    private JsonObject error(String message) {
        JsonObject result = new JsonObject();
        result.addProperty("error", message);
        return result;
    }
}
