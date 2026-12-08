target_sources(GViewCore PRIVATE 
    ErrorDialog.cpp 
    GViewApp.cpp 
    FileWindow.cpp 
    FileWindowProperties.cpp 
    Instance.cpp 
    SelectTypeDialog.cpp 
    TutorialWindow.cpp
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
    HeadlessAnalysis.cpp
)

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
add_testing_sources(GViewCore tests_learningcourse.cpp)
