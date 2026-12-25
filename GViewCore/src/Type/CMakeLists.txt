target_sources(GViewCore PRIVATE 
	DefaultTypePlugin.cpp 
	Plugin.cpp 
	SmartAssistantPlugin.cpp
	Matcher.cpp 
        MagicMatcher.cpp
	StartsWithMatcher.cpp
	LineStartsWithMatcher.cpp
	TextParser.cpp
	FolderViewPlugin.cpp
	ViewerOrder.cpp)

add_testing_sources(GViewCore tests_viewerorder.cpp)

