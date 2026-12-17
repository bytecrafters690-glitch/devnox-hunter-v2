// ArtexSummary: headless post-script used by the ARTEX advanced-tool runner.
// It prints exactly one machine-readable line, prefixed with ARTEX_SUMMARY_JSON.
// It performs static metadata collection only: no network, no file writes.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import java.util.ArrayList;

public class ArtexSummary extends GhidraScript {

    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        int functions = fm.getFunctionCount();
        int external = 0;
        FunctionIterator fit = fm.getFunctions(true);
        while (fit.hasNext() && !monitor.isCancelled()) {
            Function f = fit.next();
            if (f.isExternal()) {
                external++;
            }
        }

        int blocks = 0;
        int execBlocks = 0;
        long initializedBytes = 0;
        StringBuilder blockJson = new StringBuilder("[");
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            blocks++;
            if (b.isExecute()) {
                execBlocks++;
            }
            if (b.isInitialized()) {
                initializedBytes += b.getSize();
            }
            if (blocks <= 25) {
                if (blocks > 1) {
                    blockJson.append(",");
                }
                blockJson.append("{\"name\":\"").append(esc(b.getName()))
                        .append("\",\"start\":\"").append(esc(b.getStart().toString()))
                        .append("\",\"size\":").append(b.getSize())
                        .append(",\"execute\":").append(b.isExecute()).append("}");
            }
        }
        blockJson.append("]");

        SymbolTable st = currentProgram.getSymbolTable();
        int symbols = st.getNumSymbols();
        int entryPoints = 0;
        ArrayList<String> eps = new ArrayList<String>();
        SymbolIterator sit = st.getAllSymbols(false);
        while (sit.hasNext() && !monitor.isCancelled()) {
            Symbol s = sit.next();
            if (s.isExternalEntryPoint()) {
                entryPoints++;
                if (eps.size() < 25) {
                    eps.add(s.getAddress().toString());
                }
            }
        }

        StringBuilder entryJson = new StringBuilder("[");
        for (int i = 0; i < eps.size(); i++) {
            if (i > 0) {
                entryJson.append(",");
            }
            entryJson.append("\"").append(esc(eps.get(i))).append("\"");
        }
        entryJson.append("]");

        StringBuilder sb = new StringBuilder("{");
        sb.append("\"program\":\"").append(esc(currentProgram.getName())).append("\",");
        sb.append("\"language\":\"").append(esc(currentProgram.getLanguageID().getIdAsString())).append("\",");
        sb.append("\"image_base\":\"").append(esc(currentProgram.getImageBase().toString())).append("\",");
        sb.append("\"md5\":\"").append(esc(currentProgram.getExecutableMD5())).append("\",");
        sb.append("\"format\":\"").append(esc(currentProgram.getExecutableFormat())).append("\",");
        sb.append("\"functions\":").append(functions).append(",");
        sb.append("\"external_functions\":").append(external).append(",");
        sb.append("\"symbols\":").append(symbols).append(",");
        sb.append("\"entry_points\":").append(entryPoints).append(",");
        sb.append("\"memory_blocks\":").append(blocks).append(",");
        sb.append("\"executable_blocks\":").append(execBlocks).append(",");
        sb.append("\"initialized_bytes\":").append(initializedBytes).append(",");
        sb.append("\"blocks\":").append(blockJson).append(",");
        sb.append("\"entry_addresses\":").append(entryJson);
        sb.append("}");
        println("ARTEX_SUMMARY_JSON:" + sb.toString());
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    b.append("\\\"");
                    break;
                case '\\':
                    b.append("\\\\");
                    break;
                case '\n':
                    b.append("\\n");
                    break;
                case '\r':
                    b.append("\\r");
                    break;
                case '\t':
                    b.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.toString();
    }
}
