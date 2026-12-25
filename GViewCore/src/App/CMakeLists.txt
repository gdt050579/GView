target_sources(GViewCore PRIVATE 
    ErrorDialog.cpp 
    GViewApp.cpp 
    FileWindow.cpp 
    FileWindowProperties.cpp 
    Instance.cpp 
    SelectTypeDialog.cpp 
    Tutorial.cpp
    TutorialWindow.cpp
    TutorialEditorWindow.cpp
    AboutWindow.cpp
    KeyConfiguratorWindow.cpp
    KeyBindings.cpp
    ViewerKeys.cpp
    QueryInterface.cpp
    LearningModeWindow.cpp
    LearningSubmitDialog.cpp
    LearningNotesWindow.cpp
    LearningCourseDialogs.cpp
    LearningScoreDialog.cpp
    LearningResume.cpp
    UpdateDialog.cpp
    GViewDesktop.cpp
    TemporaryFolder.cpp
    FileCache.cpp
    HeadlessAnalysis.cpp
)

# the tutorial shown by Help > Tutorial, embedded as bytes: its characters do not depend on the encoding the compiler expects
set(GVIEW_BUILTIN_TUTORIAL "${CMAKE_CURRENT_SOURCE_DIR}/default.tutorial")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${GVIEW_BUILTIN_TUTORIAL}")
file(READ "${GVIEW_BUILTIN_TUTORIAL}" GVIEW_BUILTIN_TUTORIAL_BYTES HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," GVIEW_BUILTIN_TUTORIAL_BYTES "${GVIEW_BUILTIN_TUTORIAL_BYTES}")
string(REGEX REPLACE "(0x0a,)" "\\1\n    " GVIEW_BUILTIN_TUTORIAL_BYTES "${GVIEW_BUILTIN_TUTORIAL_BYTES}")
configure_file("${PROJECT_SOURCE_DIR}/../cmake/BuiltinTutorial.hpp.in" "${CMAKE_CURRENT_BINARY_DIR}/BuiltinTutorial.hpp" @ONLY)
target_include_directories(GViewCore PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")

# change detection of the persistent storage of the web build: pure logic, built everywhere for the unit tests
target_sources(GViewCore PRIVATE BrowserStorageDiff.cpp)
# download gate of the web build (task files are never handed to the browser): the matching is built everywhere too
target_sources(GViewCore PRIVATE BrowserDownloadGate.cpp)

if (EMSCRIPTEN)
    target_sources(GViewCore PRIVATE BrowserHost.cpp BrowserStorage.cpp BrowserLaunch.cpp StoredFilesWindow.cpp)
endif()

add_testing_sources(GViewCore tests_keybindings.cpp)
add_testing_sources(GViewCore tests_browserstorage.cpp)
add_testing_sources(GViewCore tests_browserdownloadgate.cpp)
add_testing_sources(GViewCore tests_temporaryfolder.cpp)
add_testing_sources(GViewCore tests_filecache.cpp)
add_testing_sources(GViewCore tests_learningcourse.cpp)
add_testing_sources(GViewCore tests_tutorial.cpp)
