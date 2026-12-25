target_sources(
	GViewCore PRIVATE 
	DissasmViewer.hpp
	Config.hpp
	Config.cpp
	GoToDialog.cpp
	Instance.cpp
	Settings.cpp
	SelectionEditor.cpp
	UserDefinedTypes.cpp
	DissasmProperties.cpp
	DissasmKeyEvents.cpp
	SingleSelectionDataWindow.cpp
	AdvancedSelection.hpp
	AdvancedSelection.cpp
	DissasmDataTypes.hpp
	DissasmDataTypes.cpp
	DissasmCodeZone.hpp
	DissasmCodeZone.cpp
	DissasmFunctionUtils.hpp
	DissasmFunctionUtils.cpp
	DissasmCache.hpp
	DissasmCache.cpp
	DissasmLegacyCache.hpp
	DissasmLegacyCache.cpp
	DissasmAnalysisExport.hpp
	DissasmAnalysisExport.cpp
	DissasmChainedFixups.hpp
	DissasmChainedFixups.cpp
	DissasmObjC.hpp
	DissasmObjC.cpp
	DissasmRtti.hpp
	DissasmRtti.cpp
	DissasmImportOrdinals.hpp
	DissasmImportOrdinals.cpp
	DissasmAssistantRequest.hpp
	DissasmAnnotations.hpp
	DissasmAnnotations.cpp
	DissasmZoneEdit.hpp
	DissasmZoneEdit.cpp
	DissasmZoneEditDialog.hpp
	DissasmZoneEditDialog.cpp
	DissasmZoneRanges.hpp
	DissasmStructureEdit.hpp
	DissasmStructureEdit.cpp
	DissasmStructureEditDialog.hpp
	DissasmStructureEditDialog.cpp
	DissasmSignatures.hpp
	DissasmSignatures.cpp
	DissasmApiPrototypes.cpp
	DissasmApiStructures.cpp
	DissasmApiConstants.cpp
	DissasmComInterfaces.cpp
	DissasmAssistantRequest.cpp
	DissasmIOHelpers.hpp
	DissasmReplay.hpp
	DissasmReplay.cpp
	DissasmReplayHost.hpp
	DissasmReplayRecorder.hpp
	DissasmReplayRecorder.cpp
	DissasmReplayController.hpp
	DissasmReplayController.cpp
	DissasmWorkDocument.hpp
	DissasmWorkDocument.cpp
	DissasmReplayEditor.hpp
	DissasmReplayEditor.cpp

	x86_x64/DissasmX86.hpp        
	x86_x64/DissasmX86.cpp
	x86_x64/DissasmX86LocalVariables.hpp
	x86_x64/DissasmX86LocalVariables.cpp
	x86_x64/X86InstructionInfo.hpp
	x86_x64/X86InstructionInfo.cpp
	x86_x64/Arm64InstructionInfo.cpp
	x86_x64/Arm32InstructionInfo.cpp
	x86_x64/InstructionHelp.cpp
	x86_x64/X86SwitchTables.hpp
	x86_x64/X86SwitchTables.cpp
	x86_x64/X86UpxStub.hpp
	x86_x64/X86UpxStub.cpp

	jclass/allocator.cpp
	jclass/ast.cpp
	jclass/ast.hpp
	jclass/buffer_reader.cpp
	jclass/class_parser.cpp
	jclass/class_parser.hpp
	jclass/global.hpp
	jclass/raw_opcodes.hpp
	jclass/DissasmJClass.cpp
)

add_testing_sources(GViewCore tests_dissasmviewer.cpp)
add_testing_sources(GViewCore "tests_dissasmreplay.cpp;tests_dissasm_fixture.hpp;tests_dissasm_fuzz.hpp")
target_sources(GViewCore PRIVATE jclass/GViewJClass.natvis)
add_testing_sources(GViewCore tests_dissasm_zone_buttons.cpp)
add_testing_sources(GViewCore tests_dissasm_file_content.cpp)
add_testing_sources(GViewCore tests_dissasm_collapsible_zones.cpp)
add_testing_sources(GViewCore tests_dissasm_upx.cpp)
add_testing_sources(GViewCore tests_dissasm_structures.cpp)
add_testing_sources(GViewCore tests_dissasm_user_labels.cpp)
add_testing_sources(GViewCore tests_dissasm_zone_edit.cpp)
add_testing_sources(GViewCore tests_dissasm_structure_edit.cpp)
add_testing_sources(GViewCore tests_dissasm_cache.cpp)
